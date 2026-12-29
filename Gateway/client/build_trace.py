#!/usr/bin/env python3
"""
YAML Generator - 
Generates YAML dataset including ONLY traces that fully meet the strict criteria:
- logs.txt (non-empty)
- pid.txt (exists; logs_pid.txt is also accepted)
- clean.pcap (exists, valid)
- {folder_name}.pcap (original exists)
- meta.json (exists)
- malware source executable (exists in source folder)
"""

import os
import json
import yaml
import hashlib
import argparse
import datetime
import sys
import struct

MALWARE_SRC_DIR = "/mnt/data/trace/Bazaar.2025.08/exe"

def calculate_sha256(file_path):
    sha256_hash = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception as e:
        print(f" [!] Error calculating SHA256 for {file_path}: {e}")
        return None

def get_pcap_stats_fast(pcap_path):
    """
    Extract statistics from PCAP using fast binary parsing (No Scapy).
    Returns: (packet_count, total_bytes, first_timestamp, last_timestamp)
    """
    if not os.path.exists(pcap_path) or os.path.getsize(pcap_path) == 0:
        return 0, 0, None, None

    count = 0
    first_ts = None
    last_ts = None
    total_size = os.path.getsize(pcap_path)

    try:
        with open(pcap_path, 'rb') as f:
            gh = f.read(24)
            if len(gh) < 24: return 0, 0, None, None

            magic = gh[:4]
            if magic == b'\xa1\xb2\xc3\xd4': endian = '>'
            elif magic == b'\xd4\xc3\xb2\xa1': endian = '<'
            else: endian = '<'

            while True:
                ph = f.read(16)
                if len(ph) < 16: break
                ts_sec, ts_usec, incl_len, _ = struct.unpack(endian + 'IIII', ph)

                current_ts = float(ts_sec) + (float(ts_usec) / 1000000.0)

                if count == 0: first_ts = current_ts
                last_ts = current_ts

                f.seek(incl_len, 1)
                count += 1

        return count, total_size, first_ts, last_ts
    except Exception:
        return 0, 0, None, None

def validate_folder_strict(folder_path, folder_name):
    """
    Validate that folder contains ALL required files for the strict dataset.
    """
    logs_p = os.path.join(folder_path, "logs.txt")
    pid_p = os.path.join(folder_path, "pid.txt")
    if not os.path.exists(pid_p):
        pid_p = os.path.join(folder_path, "logs_pid.txt")
    meta_p = os.path.join(folder_path, "meta.json")
    pcap_clean = os.path.join(folder_path, "clean.pcap")
    pcap_orig = os.path.join(folder_path, f"{folder_name}.pcap")
    malware_src = os.path.join(MALWARE_SRC_DIR, f"{folder_name}.exe")

    required_files = [logs_p, pid_p, meta_p, pcap_clean, pcap_orig]
    if not all(os.path.exists(f) for f in required_files):
        return False

    if os.path.getsize(logs_p) == 0:
        return False

    if os.path.getsize(pcap_clean) == 0:
        return False

    if not os.path.exists(malware_src):
        return False

    return True

def load_vt_cache(folder_path):
    cache_p = os.path.join(folder_path, "vt_info.json")
    if not os.path.exists(cache_p): return None
    try:
        with open(cache_p, 'r') as f: return json.load(f)
    except: return None

def load_meta(folder_path):
    meta_p = os.path.join(folder_path, "meta.json")
    try:
        with open(meta_p, 'r') as f: return json.load(f)
    except: return None

def build_entry(folder_name, meta, pcap_path, sha256_pcap, sha256_malware, stats, vt_info, description):
    packets, total_bytes, first_ts, last_ts = stats
    rel_uri = os.path.join(folder_name, "clean.pcap")

    entry = {
        "description": description,
        "infected_mac_address": meta.get("infected_mac_address"),
        "infected_ip_address": meta.get("infected_ip_address"),
        "gateway_mac_address": meta.get("gateway_mac_address"),
        "gateway_ip_address": meta.get("gateway_ip_address"),
        "bytes": total_bytes,
        "trace_generation_time": os.path.getmtime(pcap_path),
        "packets": packets,
        "trace_sha256": sha256_pcap,
        "binary_sha256": sha256_malware,
        "binary_date": int(first_ts) if first_ts else 0,
        "trace_name": folder_name,
        "trace_uri": rel_uri.replace("\\", "/"),
        "first_packet_ts": first_ts,
        "last_packet_ts": last_ts,
    }

    if vt_info:
        if "binary_date" in vt_info: entry["binary_date"] = float(vt_info.get("binary_date", 0))
        if "stats" in vt_info: entry["vt_last_analysis_stats"] = vt_info.get("stats")
        if "categories" in vt_info: entry["vt_popular_threat_category"] = vt_info.get("categories")
        if "trace_name_vt" in vt_info: entry["trace_name"] = vt_info.get("trace_name_vt") # Usa nome VT se c'è

    return entry

def reorder_entry(entry):
    field_order = [
        "binary_date", "bytes", "description",
        "gateway_ip_address", "gateway_mac_address",
        "infected_ip_address", "infected_mac_address",
        "packets", "trace_sha256", "binary_sha256", "trace_generation_time",
        "trace_name", "trace_uri",
        "vt_last_analysis_stats", "vt_popular_threat_category",
        "first_packet_ts", "last_packet_ts"
    ]
    return {k: entry[k] for k in field_order if k in entry}

def process_distributed(base_dir, output_path, limit, title, description, version, creation_date):
    descriptor = {
        "title": title,
        "description": description,
        "creation_date": creation_date,
        "version": version,
        "traces": []
    }

    if not os.path.exists(base_dir):
        print(f"ERROR: Base directory not found: {base_dir}")
        sys.exit(1)

    folders = sorted([f for f in os.listdir(base_dir) if os.path.isdir(os.path.join(base_dir, f))])

    processed_count = 0
    skipped_count = 0

    print(f"[*] Starting STRICT processing...")
    print(f"[*] Base dir: {base_dir}")
    print(f"[*] Malware Source dir: {MALWARE_SRC_DIR}")

    for folder_name in folders:
        if limit and processed_count >= limit: break

        folder_path = os.path.join(base_dir, folder_name)

        if not validate_folder_strict(folder_path, folder_name):
            skipped_count += 1
            # print(f"Skipping {folder_name}")
            continue

        meta = load_meta(folder_path)
        if not meta:
            skipped_count += 1
            continue

        pcap_path = os.path.join(folder_path, "clean.pcap")
        malware_path = os.path.join(MALWARE_SRC_DIR, f"{folder_name}.exe")

        sha256_malware = calculate_sha256(malware_path)
        sha256_pcap = calculate_sha256(pcap_path)

        if not sha256_malware:
            skipped_count += 1
            continue

        stats = get_pcap_stats_fast(pcap_path)
        if stats[0] == 0: 
            skipped_count += 1
            continue

        vt_info = load_vt_cache(folder_path)

        entry = build_entry(folder_name, meta, pcap_path, sha256_pcap, sha256_malware, stats, vt_info, description)
        entry = reorder_entry(entry)

        descriptor["traces"].append(entry)
        processed_count += 1

        status = "✓ VT" if vt_info else "✗ NO VT"
        print(f"[{processed_count}] {folder_name:<40} {status}")

    print(f"\n[*] Writing YAML to: {output_path}")
    with open(output_path, 'w') as f:
        yaml.dump(descriptor, f, sort_keys=False, default_flow_style=False)

    print(f"   SUCCESS!")
    print(f"   Processed (Included): {processed_count}")
    print(f"   Skipped (Excluded):   {skipped_count}")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-dir", required=True)
    parser.add_argument("--output", default="dataset_strict.yaml")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--title", default="Bazaar Collection 2025.08")
    parser.add_argument("--description", default="Traffic generated running VxUnderground Bazaar Collection 2025.08")
    parser.add_argument("--version", default="1.0")
    parser.add_argument("--creation-date", default=None)

    args = parser.parse_args()

    if args.creation_date is None:
        args.creation_date = datetime.datetime.now().strftime("%d/%m/%Y")

    process_distributed(args.base_dir, args.output, args.limit, args.title, args.description, args.version, args.creation_date)

if __name__ == "__main__":
    main()