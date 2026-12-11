"""
OCI Always Free A1 "sniper".

Keeps trying to launch a VM.Standard.A1.Flex instance until Oracle has capacity,
then emails you the details. Designed to run from GitHub Actions on a cron, but
works the same on any Linux box.

You get an email when the script:
  - creates the instance (full details),
  - stops because of an error, a limit problem, or a cancellation,
  - finishes a run without capacity (only if NOTIFY_ON_NO_CAPACITY=true).

SAFE FOR PUBLIC REPOS: GitHub Actions logs of a public repo are public, so this
script never prints OCIDs, IPs, emails or names of your resources. Everything
it logs goes through redact(), and the sensitive details are sent only by email.

All configuration comes from environment variables (see README.md).
"""

import os
import random
import re
import signal
import smtplib
import sys
import time
from email.message import EmailMessage

import oci

IN_GITHUB = os.environ.get("GITHUB_ACTIONS") == "true"
START_TIME = time.time()

# --------------------------------------------------------------------------- #
# Redaction - nothing identifying may reach the (public) log
# --------------------------------------------------------------------------- #

_REDACT_PATTERNS = [
    (re.compile(r"ocid1\.[A-Za-z0-9._-]+"), "ocid1.***"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "x.x.x.x"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "***@***"),
    (re.compile(r"\b[A-Za-z0-9]{4}:[A-Z]{2}-[A-Z]+-\d-(AD-\d)\b"), r"****:\1"),
    (re.compile(r"(?:[0-9a-f]{2}:){15}[0-9a-f]{2}", re.I), "**:**"),
    (re.compile(r"-----BEGIN[\s\S]*?-----END[^-]*-----"), "[private key]"),
    (re.compile(r"https?://\S+"), "[url]"),  # SDK errors embed OCIDs in URLs
]


def redact(text):
    text = str(text)
    for pattern, repl in _REDACT_PATTERNS:
        text = pattern.sub(repl, text)
    return text


def mask(value):
    """Ask GitHub to mask a value we discovered at runtime (belt and braces)."""
    if IN_GITHUB and value:
        print(f"::add-mask::{value}", flush=True)


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {redact(msg)}", flush=True)


# --------------------------------------------------------------------------- #
# Config helpers
# --------------------------------------------------------------------------- #


def env(name, default=None, required=False):
    value = os.environ.get(name, "").strip()
    if not value:
        if required:
            fail(f"Missing required setting: {name}")
        return default
    return value


def env_bool(name, default=False):
    value = env(name)
    if value is None:
        return default
    return value.lower() in ("1", "true", "yes", "on")


# --------------------------------------------------------------------------- #
# Notifications (read first so that fail() can always send a stop message)
# --------------------------------------------------------------------------- #

SMTP_HOST = env("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(env("SMTP_PORT", "465"))
SMTP_USER = env("SMTP_USER")
SMTP_PASS = env("SMTP_PASS")
EMAIL_TO = env("EMAIL_TO", SMTP_USER)
# A run that ends without capacity is normal. Emailing every run (every ~30 min)
# gets noisy, so it is off by default. Errors and cancellations always email.
NOTIFY_ON_NO_CAPACITY = env_bool("NOTIFY_ON_NO_CAPACITY", False)


def send_email(subject, body):
    if not (SMTP_USER and SMTP_PASS and EMAIL_TO):
        log("Email not configured (SMTP_USER / SMTP_PASS / EMAIL_TO) - skipping email.")
        return
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = SMTP_USER
    msg["To"] = EMAIL_TO
    msg.set_content(body)
    try:
        if SMTP_PORT == 465:
            with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=20) as s:
                s.login(SMTP_USER, SMTP_PASS)
                s.send_message(msg)
        else:
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as s:
                s.starttls()
                s.login(SMTP_USER, SMTP_PASS)
                s.send_message(msg)
        log("Email sent.")
    except Exception as exc:  # never let email failure hide a created instance
        log(f"Email failed: {type(exc).__name__}: {exc}")


def notify_stop(reason, details=""):
    """Email a 'the sniper stopped' message. Details are redacted."""
    elapsed = int((time.time() - START_TIME) // 60)
    body = (
        f"The OCI sniper stopped: {reason}\n\n"
        f"{redact(details)}\n\n"
        f"Ran for about {elapsed} min.\n"
        f"Time: {time.strftime('%Y-%m-%d %H:%M:%S %Z')}\n"
    )
    send_email(f"OCI sniper stopped: {reason}", body)


def fail(msg):
    log(f"ERROR: {msg}")
    notify_stop("error", msg)
    sys.exit(1)


def describe_error(err):
    """Short, safe description of an OCI ServiceError (its str() leaks OCIDs)."""
    return redact(f"HTTP {err.status} {err.code}: {err.message}")


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #


def parse_shapes(raw):
    """'2:12,1:6' -> [(2.0, 12.0), (1.0, 6.0)]"""
    shapes = []
    try:
        for part in raw.split(","):
            if part.strip():
                ocpus, mem = part.strip().split(":")
                shapes.append((float(ocpus), float(mem)))
    except ValueError:
        fail("SHAPE_CONFIGS must look like '2:12,1:6'")
    if not shapes:
        fail("SHAPE_CONFIGS is empty")
    return shapes


TENANCY = env("OCI_TENANCY_OCID", required=True)
OCI_CONFIG = {
    "user": env("OCI_USER_OCID", required=True),
    "tenancy": TENANCY,
    "fingerprint": env("OCI_FINGERPRINT", required=True),
    "key_content": env("OCI_PRIVATE_KEY", required=True),
    "region": env("OCI_REGION", "ap-mumbai-1"),
}
if env("OCI_KEY_PASSPHRASE"):
    OCI_CONFIG["pass_phrase"] = env("OCI_KEY_PASSPHRASE")

COMPARTMENT = env("OCI_COMPARTMENT_OCID", TENANCY)
SSH_PUBLIC_KEY = env("SSH_PUBLIC_KEY", required=True)
if "PRIVATE KEY" in SSH_PUBLIC_KEY or not SSH_PUBLIC_KEY.startswith(("ssh-", "ecdsa-")):
    fail("SSH_PUBLIC_KEY must be the contents of your .pub file (starts with 'ssh-rsa'). "
         "It looks like a private key was pasted - never use the private key here.")

SUBNET_OCID = env("OCI_SUBNET_OCID")                  # auto-detected if empty
IMAGE_OCID = env("OCI_IMAGE_OCID")                    # auto-detected if empty
AVAILABILITY_DOMAIN = env("OCI_AVAILABILITY_DOMAIN")  # auto-detected if empty

SHAPE = env("SHAPE", "VM.Standard.A1.Flex")
# Tried in order on every attempt: biggest free size first, then smaller ones.
SHAPE_CONFIGS = parse_shapes(env("SHAPE_CONFIGS", "2:12,1:6,1:2"))
# Fixed shapes (e.g. VM.Standard.E2.1.Micro) take no size; try them once per attempt.
IS_FLEX = SHAPE.endswith(".Flex")
if not IS_FLEX:
    SHAPE_CONFIGS = [(0, 0)]
BOOT_VOLUME_GB = int(env("BOOT_VOLUME_GB", "100"))
DISPLAY_NAME = env("DISPLAY_NAME", "looope_primary_server")
OS_NAME = env("OS_NAME", "Canonical Ubuntu")
OS_VERSION = env("OS_VERSION", "24.04")

RETRY_INTERVAL = int(env("RETRY_INTERVAL_SECONDS", "120"))
RUN_MINUTES = float(env("RUN_MINUTES", "25"))  # how long one run keeps trying
RATE_LIMIT_BASE = int(env("RATE_LIMIT_BASE_SECONDS", "120"))  # first 429 wait
RATE_LIMIT_MAX = int(env("RATE_LIMIT_MAX_SECONDS", "1800"))   # never wait longer

NO_RETRY = oci.retry.NoneRetryStrategy()

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def set_github_output(key, value):
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={value}\n")


def jitter(seconds):
    """Randomize waits so retries never line up into a steady rhythm."""
    return seconds * random.uniform(0.7, 1.3)


def backoff_seconds(streak):
    """Exponential backoff: ~2 min, 4, 8, 16, capped at RATE_LIMIT_MAX."""
    return jitter(min(RATE_LIMIT_MAX, RATE_LIMIT_BASE * 2 ** streak))


def retry_after_seconds(err):
    """Honor the Retry-After header when Oracle sends one."""
    headers = getattr(err, "headers", None) or {}
    value = headers.get("retry-after") or headers.get("Retry-After")
    try:
        return float(value) if value else None
    except (TypeError, ValueError):
        return None


def is_capacity_error(err):
    # Oracle reports "Out of host capacity" as an HTTP 500, so this check must
    # run BEFORE the generic 5xx handling.
    return "capacity" in f"{err.code} {err.message}".lower()


def find_existing_instance(compute):
    instances = oci.pagination.list_call_get_all_results(
        compute.list_instances, compartment_id=COMPARTMENT, display_name=DISPLAY_NAME
    ).data
    for inst in instances:
        if inst.lifecycle_state not in ("TERMINATED", "TERMINATING"):
            return inst
    return None


def pick_availability_domain(identity):
    if AVAILABILITY_DOMAIN:
        return AVAILABILITY_DOMAIN
    ads = identity.list_availability_domains(compartment_id=TENANCY).data
    if not ads:
        fail("No availability domains found - check region / credentials.")
    mask(ads[0].name)
    return ads[0].name


def pick_subnet(network):
    if SUBNET_OCID:
        return SUBNET_OCID
    subnets = oci.pagination.list_call_get_all_results(
        network.list_subnets, compartment_id=COMPARTMENT, lifecycle_state="AVAILABLE"
    ).data
    public = [s for s in subnets if not s.prohibit_public_ip_on_vnic]
    # A public subnet is only reachable if its route table points at an internet gateway.
    usable = [s for s in public if has_internet_route(network, s.route_table_id)]
    if not usable:
        fail("No public subnet with an internet gateway found. In the OCI console: "
             "Networking > Virtual Cloud Networks > Start VCN Wizard > "
             "'Create VCN with Internet Connectivity'.")
    log(f"Internet-connected public subnet found ({len(usable)} available, using the first).")
    return usable[0].id


def has_internet_route(network, route_table_id):
    try:
        rules = network.get_route_table(route_table_id).data.route_rules or []
    except oci.exceptions.ServiceError:
        return False
    return any(r.network_entity_id and r.network_entity_id.startswith("ocid1.internetgateway")
               and r.destination == "0.0.0.0/0" for r in rules)


def pick_image(compute):
    if IMAGE_OCID:
        return IMAGE_OCID
    images = compute.list_images(
        compartment_id=COMPARTMENT,
        operating_system=OS_NAME,
        operating_system_version=OS_VERSION,
        shape=SHAPE,
        sort_by="TIMECREATED",
        sort_order="DESC",
    ).data
    preferred = [i for i in images if "minimal" not in i.display_name.lower()
                 and "gpu" not in i.display_name.lower()]
    chosen = (preferred or images or [None])[0]
    if chosen is None:
        fail(f"No image found for {OS_NAME} {OS_VERSION} on {SHAPE}. Set OCI_IMAGE_OCID.")
    log(f"Using image: {chosen.display_name}")  # public Oracle image name, not secret
    return chosen.id


def public_ip_of(compute, network, instance_id):
    atts = compute.list_vnic_attachments(
        compartment_id=COMPARTMENT, instance_id=instance_id
    ).data
    for att in atts:
        if att.lifecycle_state == "ATTACHED":
            vnic = network.get_vnic(att.vnic_id).data
            if vnic.public_ip:
                return vnic.public_ip
    return None


def wait_until_running(compute, instance_id, timeout=600):
    end = time.time() + timeout
    state = None
    while time.time() < end:
        state = compute.get_instance(instance_id).data.lifecycle_state
        if state in ("RUNNING", "TERMINATED", "TERMINATING"):
            return state
        time.sleep(10)
    return state


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #


def run():
    identity = oci.identity.IdentityClient(OCI_CONFIG)
    compute = oci.core.ComputeClient(OCI_CONFIG)
    network = oci.core.VirtualNetworkClient(OCI_CONFIG)

    if find_existing_instance(compute):
        log("Instance already exists. Nothing to do.")
        set_github_output("done", "true")
        return

    ad = pick_availability_domain(identity)
    subnet_id = pick_subnet(network)
    image_id = pick_image(compute)
    sizes = ", ".join(f"{o:g} OCPU/{m:g} GB" for o, m in SHAPE_CONFIGS) if IS_FLEX else "fixed size"
    log(f"Region {OCI_CONFIG['region']} | {SHAPE} | trying: {sizes}")

    deadline = time.time() + RUN_MINUTES * 60
    attempt = 0
    rate_streak = 0  # consecutive throttled/erroring attempts, drives the backoff
    stats = {"capacity": 0, "throttled": 0, "server_errors": 0}

    while True:
        attempt += 1
        wait = jitter(RETRY_INTERVAL)
        throttled = False
        limit_hits = 0

        for ocpus, mem in SHAPE_CONFIGS:
            size = f"{ocpus:g} OCPU/{mem:g} GB" if IS_FLEX else "fixed size"
            details = oci.core.models.LaunchInstanceDetails(
                compartment_id=COMPARTMENT,
                availability_domain=ad,
                display_name=DISPLAY_NAME,
                shape=SHAPE,
                shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
                    ocpus=ocpus, memory_in_gbs=mem
                ) if IS_FLEX else None,
                source_details=oci.core.models.InstanceSourceViaImageDetails(
                    image_id=image_id, boot_volume_size_in_gbs=BOOT_VOLUME_GB
                ),
                create_vnic_details=oci.core.models.CreateVnicDetails(
                    subnet_id=subnet_id, assign_public_ip=True
                ),
                metadata={"ssh_authorized_keys": SSH_PUBLIC_KEY},
            )
            try:
                inst = compute.launch_instance(details, retry_strategy=NO_RETRY).data
            except oci.exceptions.ServiceError as err:
                # 1) Capacity first: Oracle sends it as HTTP 500.
                if is_capacity_error(err):
                    stats["capacity"] += 1
                    log(f"#{attempt} {size}: out of capacity")
                    time.sleep(jitter(3))
                    continue

                # 2) Rate limit or transient server error: back off and retry.
                if err.status == 429 or err.status >= 500:
                    if err.status == 429:
                        stats["throttled"] += 1
                        log(f"#{attempt} rate limited (429) - backing off")
                    else:
                        stats["server_errors"] += 1
                        log(f"#{attempt} server error ({err.status}) - backing off")
                    wait = max(backoff_seconds(rate_streak), retry_after_seconds(err) or 0)
                    rate_streak += 1
                    throttled = True
                    break

                # 3) Quota problems.
                if err.code == "LimitExceeded" or "limit" in (err.message or "").lower():
                    # Quota partly used elsewhere? A smaller size may still fit.
                    log(f"#{attempt} {size}: service limit exceeded")
                    limit_hits += 1
                    if limit_hits == len(SHAPE_CONFIGS):
                        notify_stop(
                            "limit exceeded",
                            f"Every size was refused with a limit error:\n{err.message}\n\n"
                            "You probably already use your free A1 quota on another instance.",
                        )
                        set_github_output("done", "true")
                        return
                    continue

                # 4) Anything else (auth, bad request, ...) is a real error.
                raise

            mask(inst.id)
            log(f"Launch accepted with {size}! Waiting for RUNNING...")
            state = wait_until_running(compute, inst.id)
            if state in ("TERMINATED", "TERMINATING"):
                log(f"Instance went to {state} (capacity reclaimed). Retrying.")
                continue

            ip = public_ip_of(compute, network, inst.id)
            mask(ip)
            ip_text = ip or "(not assigned yet - check the console)"
            log(f"SUCCESS: instance is {state}. Details sent by email (not logged).")
            send_email(
                "OCI instance created",
                f"Your Oracle Cloud instance is ready.\n\n"
                f"Name:      {DISPLAY_NAME}\n"
                f"Shape:     {SHAPE} ({size} RAM)\n"
                f"Region:    {OCI_CONFIG['region']}\n"
                f"State:     {state}\n"
                f"Public IP: {ip_text}\n"
                f"OCID:      {inst.id}\n\n"
                f"Connect:   ssh -i <your-private-key> ubuntu@{ip_text}\n"
                f"(Oracle Linux images use the user 'opc' instead of 'ubuntu'.)\n\n"
                f"The GitHub workflow will now disable itself.\n",
            )
            set_github_output("done", "true")
            return

        if not throttled:
            rate_streak = 0

        if time.time() + wait > deadline:
            summary = (
                f"No capacity this run after {attempt} attempt(s).\n"
                f"Out of capacity: {stats['capacity']}, "
                f"rate limited: {stats['throttled']}, "
                f"server errors: {stats['server_errors']}.\n"
                f"The next scheduled run will retry."
            )
            log(summary.replace("\n", " "))
            if NOTIFY_ON_NO_CAPACITY:
                notify_stop("no capacity this run", summary)
            return
        time.sleep(wait)


def _on_sigterm(signum, frame):
    # GitHub sends SIGTERM when a job is cancelled or times out.
    raise KeyboardInterrupt


def main():
    signal.signal(signal.SIGTERM, _on_sigterm)
    # Never let a raw traceback reach the log: OCI errors embed OCIDs and URLs.
    try:
        run()
    except KeyboardInterrupt:
        log("Interrupted (cancelled or timed out).")
        notify_stop("interrupted", "The run was cancelled or timed out before it finished.")
        sys.exit(130)
    except oci.exceptions.ServiceError as err:
        hint = ""
        if err.status in (401, 404):
            hint = " (check OCI_USER_OCID / OCI_TENANCY_OCID / OCI_FINGERPRINT / OCI_PRIVATE_KEY and policies)"
        fail(describe_error(err) + hint)
    except oci.exceptions.InvalidConfig as err:
        fields = err.args[0] if err.args and isinstance(err.args[0], dict) else {}
        fail(f"Invalid OCI config, check these secrets: {', '.join(fields) or 'unknown'}")
    except Exception as err:
        fail(f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    main()
