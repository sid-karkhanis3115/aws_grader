#!/usr/bin/env python3
"""
AWS + Ansible + Docker Assignment Grader
- Run on the student's machine (uses their AWS credentials/region).
- Writes a CSV row summarizing checks.

Minimal AWS permissions needed:
  ec2:DescribeVpcs, ec2:DescribeSubnets, ec2:DescribeInternetGateways,
  ec2:DescribeRouteTables, ec2:DescribeNatGateways, ec2:DescribeInstances,
  ec2:DescribeSecurityGroups, ec2:DescribeNetworkInterfaces

Usage examples:
  python grader.py --region ap-south-1 --name "Jane Doe" --roll 23CS001
  python grader.py --region ap-south-1 --name "Jane Doe" --roll 23CS001 --vpc-id vpc-0123456789abcdef0
"""

import argparse
import csv
import sys
import time
import socket
import subprocess
from contextlib import closing
from typing import Dict, Any, List, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

try:
    import requests
except Exception:
    requests = None  # We'll handle gracefully

FIELDS = [
    "student_name", "roll", "region",
    "found_vpc", "vpc_id",
    "has_public_subnet", "has_private_subnet",
    "igw_attached", "public_rt_to_igw", "private_rt_to_nat",
    "nat_present",
    "private_instance_ok", "jump_instance_ok", "web_instance_ok",
    "private_ssh_from_jump_only",
    "http_80_world_open",
    "web_page_has_name_and_roll",
    "ansible_installed",
    "docker_installed",
    "docker_container_ok",
    "web_public_ip",
    "notes"
]

def note_append(notes: List[str], msg: str):
    print(" - " + msg)
    notes.append(msg)

def bool_str(b: bool) -> str:
    return "PASS" if b else "FAIL"

def by_tag(resource_tags: List[Dict[str, str]]) -> Dict[str, str]:
    return {t.get("Key"): t.get("Value") for t in (resource_tags or [])}

def get_vpc(ec2, roll: str, vpc_id: Optional[str]) -> Optional[Dict[str, Any]]:
    try:
        if vpc_id:
            vpcs = ec2.describe_vpcs(VpcIds=[vpc_id]).get("Vpcs", [])
            return vpcs[0] if vpcs else None
        vpcs = ec2.describe_vpcs(
            Filters=[
                {"Name": "tag:Assignment", "Values": ["VPC-Ansible"]},
                {"Name": "tag:Roll", "Values": [roll]},
            ]
        ).get("Vpcs", [])
        return vpcs[0] if vpcs else None
    except (BotoCoreError, ClientError):
        return None

def list_subnets(ec2, vpc_id: str):
    return ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]).get("Subnets", [])

def list_igws(ec2, vpc_id: str):
    igws = ec2.describe_internet_gateways(
        Filters=[{"Name": "attachment.vpc-id", "Values": [vpc_id]}]
    ).get("InternetGateways", [])
    return igws

def list_route_tables(ec2, vpc_id: str):
    return ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]).get("RouteTables", [])

def list_nat_gateways(ec2, vpc_id: str):
    ngw = ec2.describe_nat_gateways(
        Filter=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "state", "Values": ["available"]}]
    ).get("NatGateways", [])
    return ngw

def list_instances(ec2, vpc_id: str):
    res = ec2.describe_instances(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "instance-state-name", "Values": ["running"]}]
    )
    instances = []
    for r in res.get("Reservations", []):
        for i in r.get("Instances", []):
            instances.append(i)
    return instances

def is_public_subnet(sn):
    return sn.get("MapPublicIpOnLaunch", False)

def route_to(target: str, rtb) -> bool:
    # target: "igw" or "nat"
    for r in rtb.get("Routes", []):
        if r.get("DestinationCidrBlock") == "0.0.0.0/0":
            if target == "igw" and r.get("GatewayId", "").startswith("igw-"):
                return True
            if target == "nat" and r.get("NatGatewayId", "").startswith("nat-"):
                return True
    return False

def get_sg_map(ec2, sg_ids: List[str]) -> Dict[str, Dict[str, Any]]:
    sgs = ec2.describe_security_groups(GroupIds=sg_ids).get("SecurityGroups", [])
    return {sg["GroupId"]: sg for sg in sgs}

def sg_allows_ssh_from_sg(target_sg, source_sg_id: str) -> bool:
    for perm in target_sg.get("IpPermissions", []):
        if perm.get("IpProtocol") in ["tcp", "-1"] and perm.get("FromPort", 0) <= 22 <= perm.get("ToPort", 65535):
            for pair in perm.get("UserIdGroupPairs", []):
                if pair.get("GroupId") == source_sg_id:
                    return True
    return False

def sg_allows_http_world(sg) -> bool:
    for perm in sg.get("IpPermissions", []):
        if perm.get("IpProtocol") == "tcp" and perm.get("FromPort") == 80 and perm.get("ToPort") == 80:
            for rng in perm.get("IpRanges", []):
                if rng.get("CidrIp") == "0.0.0.0/0":
                    return True
    return False

def try_http(url: str, expect_tokens: List[str], timeout=5) -> bool:
    if requests is None:
        return False
    try:
        r = requests.get(url, timeout=timeout)
        content = r.text.lower()
        return all(tok.lower() in content for tok in expect_tokens)
    except Exception:
        return False

def which(cmd: str) -> bool:
    try:
        subprocess.run([cmd, "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        return True
    except Exception:
        return False

def docker_run_check(student_name: str, roll: str) -> bool:
    # Looks for an image named 'student-apache', runs it on :8080, curls the page, tears down.
    # Won't build or modify the student's system beyond start/stop.
    try:
        subprocess.run(["docker", "image", "inspect", "student-apache"], check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except Exception:
        return False

    # Find a free local port 8080 or next few
    port = 8080
    for p in [8080, 18080, 28080]:
        with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
            if s.connect_ex(("127.0.0.1", p)) != 0:
                port = p
                break

    cname = f"grader-check-{int(time.time())}"
    try:
        subprocess.run(["docker", "run", "-d", "-p", f"{port}:80", "--name", cname, "student-apache"],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except Exception:
        return False
    try:
        # give server a moment
        time.sleep(2)
        ok = try_http(f"http://127.0.0.1:{port}", [student_name, roll], timeout=5)
        return ok
    finally:
        try:
            subprocess.run(["docker", "rm", "-f", cname], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except Exception:
            pass

def main():
    parser = argparse.ArgumentParser(description="Grade AWS + Ansible + Docker assignment.")
    parser.add_argument("--region", required=True, help="AWS region (e.g., ap-south-1)")
    parser.add_argument("--name", required=True, help="Student name (expected on web page)")
    parser.add_argument("--roll", required=True, help="Student roll number (tag filter and expected on web page)")
    parser.add_argument("--vpc-id", help="Optional VPC ID to target directly")
    parser.add_argument("--csv", default=None, help="CSV output file (default: grading_result_<roll>.csv)")
    args = parser.parse_args()

    csv_path = args.csv or f"grading_result_{args.roll}.csv"
    notes: List[str] = []

    # AWS clients
    config = Config(retries={"max_attempts": 3, "mode": "standard"}, region_name=args.region)
    ec2 = boto3.client("ec2", config=config)

    # Results
    result = {k: "" for k in FIELDS}
    result.update({
        "student_name": args.name,
        "roll": args.roll,
        "region": args.region,
        "found_vpc": "FAIL",
        "vpc_id": "",
        "has_public_subnet": "FAIL",
        "has_private_subnet": "FAIL",
        "igw_attached": "FAIL",
        "public_rt_to_igw": "FAIL",
        "private_rt_to_nat": "FAIL",
        "nat_present": "FAIL",
        "private_instance_ok": "FAIL",
        "jump_instance_ok": "FAIL",
        "web_instance_ok": "FAIL",
        "private_ssh_from_jump_only": "FAIL",
        "http_80_world_open": "FAIL",
        "web_page_has_name_and_roll": "FAIL",
        "ansible_installed": "FAIL",
        "docker_installed": "FAIL",
        "docker_container_ok": "FAIL",
        "web_public_ip": "",
        "notes": "",
    })

    print(f"== Grading for {args.name} / {args.roll} in {args.region} ==")

    # --- VPC
    vpc = get_vpc(ec2, args.roll, args.vpc_id)
    if not vpc:
        note_append(notes, "VPC not found by tags Assignment=VPC-Ansible & Roll or by provided --vpc-id.")
    else:
        result["found_vpc"] = "PASS"
        vpc_id = vpc["VpcId"]
        result["vpc_id"] = vpc_id
        print(f"VPC: {vpc_id}")

        # Subnets
        subnets = list_subnets(ec2, vpc_id)
        pub_subnets = [s for s in subnets if is_public_subnet(s)]
        priv_subnets = [s for s in subnets if not is_public_subnet(s)]
        if pub_subnets:
            result["has_public_subnet"] = "PASS"
        else:
            note_append(notes, "No public subnet (MapPublicIpOnLaunch=true) found.")
        if priv_subnets:
            result["has_private_subnet"] = "PASS"
        else:
            note_append(notes, "No private subnet (MapPublicIpOnLaunch=false) found.")

        # IGW
        igws = list_igws(ec2, vpc_id)
        if igws:
            result["igw_attached"] = "PASS"
        else:
            note_append(notes, "No Internet Gateway attached to VPC.")

        # NAT
        nat_gws = list_nat_gateways(ec2, vpc_id)
        if nat_gws:
            result["nat_present"] = "PASS"
        else:
            note_append(notes, "No NAT Gateway in VPC (required for private egress).")

        # RTs
        rtbs = list_route_tables(ec2, vpc_id)
        # Heuristic: if any RT associated to a public subnet routes to IGW -> PASS
        public_rt_ok = False
        private_rt_ok = False

        # Build subnet associations map
        subnet_to_rtb = {}
        for rtb in rtbs:
            assoc_subnet_ids = [a.get("SubnetId") for a in rtb.get("Associations", []) if a.get("SubnetId")]
            for sid in assoc_subnet_ids:
                subnet_to_rtb[sid] = rtb

        for s in pub_subnets:
            rtb = subnet_to_rtb.get(s["SubnetId"])
            if rtb and route_to("igw", rtb):
                public_rt_ok = True
        for s in priv_subnets:
            rtb = subnet_to_rtb.get(s["SubnetId"])
            if rtb and route_to("nat", rtb):
                private_rt_ok = True

        if public_rt_ok:
            result["public_rt_to_igw"] = "PASS"
        else:
            note_append(notes, "Public subnet route table missing 0.0.0.0/0 → IGW.")

        if private_rt_ok:
            result["private_rt_to_nat"] = "PASS"
        else:
            note_append(notes, "Private subnet route table missing 0.0.0.0/0 → NAT Gateway.")

        # Instances
        instances = list_instances(ec2, vpc_id)
        if not instances:
            note_append(notes, "No running instances in VPC.")
        else:
            # Classify by subnet type and attributes
            private_ok = False
            jump_ok = False
            web_ok = False
            web_public_ip = None
            private_sg = None
            jump_sg = None
            web_sg = None

            # Preload SG map lazily
            sg_cache = {}

            for i in instances:
                iid = i["InstanceId"]
                pub_ip = i.get("PublicIpAddress")
                subnet_id = i.get("SubnetId")
                # Find subnet object
                subnet = next((s for s in subnets if s["SubnetId"] == subnet_id), None)
                if not subnet:
                    continue
                is_pub = is_public_subnet(subnet)
                sgs = [sg["GroupId"] for sg in i.get("SecurityGroups", [])]

                # Web server heuristic: public subnet, has public IP
                if is_pub and pub_ip:
                    # Check SG has HTTP world-open
                    if sgs:
                        if not sg_cache:
                            pass  # lazy init below
                        if sgs:
                            sg_map = get_sg_map(ec2, sgs)
                            allows_http = any(sg_allows_http_world(sg) for sg in sg_map.values())
                        else:
                            allows_http = False
                    else:
                        allows_http = False

                    if allows_http:
                        web_ok = True
                        web_public_ip = pub_ip
                        web_sg = sgs[0] if sgs else None

                # Jump host heuristic: public subnet, SSH likely, has public IP
                if is_pub and pub_ip:
                    jump_ok = True
                    jump_sg = sgs[0] if sgs else jump_sg

                # Private instance heuristic: private subnet, no public IP
                if (not is_pub) and (pub_ip is None):
                    private_ok = True
                    private_sg = sgs[0] if sgs else private_sg

            result["private_instance_ok"] = bool_str(private_ok)
            result["jump_instance_ok"] = bool_str(jump_ok)
            result["web_instance_ok"] = bool_str(web_ok)
            if web_public_ip:
                result["web_public_ip"] = web_public_ip

            # SG relationship: private allows SSH from jump only
            if private_ok and private_sg and jump_sg:
                try:
                    sg_map = get_sg_map(ec2, [private_sg, jump_sg])
                    psg = sg_map.get(private_sg)
                    ok = sg_allows_ssh_from_sg(psg, jump_sg)
                    result["private_ssh_from_jump_only"] = bool_str(ok)
                    if not ok:
                        note_append(notes, "Private SG does not allow SSH specifically from Jump SG.")
                except Exception:
                    note_append(notes, "Could not validate SG relationship (private←jump SSH).")

            # HTTP world
            if web_ok and web_sg:
                try:
                    sg_map = get_sg_map(ec2, [web_sg])
                    if sg_allows_http_world(sg_map[web_sg]):
                        result["http_80_world_open"] = "PASS"
                    else:
                        note_append(notes, "Web SG does not allow HTTP(80) from 0.0.0.0/0.")
                except Exception:
                    note_append(notes, "Could not validate web SG HTTP rule.")

            # Web content check
            if web_public_ip and requests is not None:
                ok = try_http(f"http://{web_public_ip}", [args.name, args.roll], timeout=5)
                result["web_page_has_name_and_roll"] = bool_str(ok)
                if not ok:
                    note_append(notes, "Web page does not contain expected Name and Roll.")
            elif web_public_ip and requests is None:
                note_append(notes, "Python 'requests' not installed; skipping web page content check.")
            else:
                note_append(notes, "Web server public IP not identified; skipping content check.")

    # Ansible
    ansible_ok = which("ansible")
    result["ansible_installed"] = bool_str(ansible_ok)
    if not ansible_ok:
        note_append(notes, "Ansible not found on PATH.")

    # Docker
    docker_ok = which("docker")
    result["docker_installed"] = bool_str(docker_ok)
    docker_container_ok = False
    if docker_ok:
        docker_container_ok = docker_run_check(args.name, args.roll)
        result["docker_container_ok"] = bool_str(docker_container_ok)
        if not docker_container_ok:
            note_append(notes, "Docker check failed (image 'student-apache' missing or page content mismatch).")
    else:
        note_append(notes, "Docker not found on PATH.")

    # CSV write
    result["notes"] = " | ".join(notes)
    write_header = True
    try:
        with open(csv_path, "r", encoding="utf-8"):
            write_header = False
    except FileNotFoundError:
        write_header = True

    with open(csv_path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if write_header:
            w.writeheader()
        w.writerow(result)

    print("\n== Summary ==")
    for k in ["found_vpc","has_public_subnet","has_private_subnet","igw_attached","public_rt_to_igw",
              "private_rt_to_nat","nat_present","private_instance_ok","jump_instance_ok","web_instance_ok",
              "private_ssh_from_jump_only","http_80_world_open","web_page_has_name_and_roll",
              "ansible_installed","docker_installed","docker_container_ok"]:
        print(f"{k:28} {result[k]}")
    print(f"\nCSV written to: {csv_path}")

if __name__ == "__main__":
    sys.exit(main())