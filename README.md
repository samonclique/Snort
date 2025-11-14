# Snort
A comprehensive guide/cheatsheet for snort
# Comprehensive Snort Guide & Cheatsheet for Cybersecurity

## Table of Contents
1. [Introduction](#introduction)
2. [Installation](#installation)
3. [Basic Configuration](#basic-configuration)
4. [Running Snort](#running-snort)
5. [Rule Syntax](#rule-syntax)
6. [Rule Examples](#rule-examples)
7. [Preprocessors](#preprocessors)
8. [Output Options](#output-options)
9. [Common Use Cases](#common-use-cases)
10. [Troubleshooting](#troubleshooting)

---

## Introduction

**Snort** is an open-source Network Intrusion Detection System (NIDS) and Intrusion Prevention System (IPS) capable of performing real-time traffic analysis and packet logging on IP networks.

### Key Features
- Real-time traffic analysis
- Protocol analysis
- Content searching/matching
- Detection of various attacks (buffer overflows, stealth port scans, CGI attacks, SMB probes, OS fingerprinting)
- Can run in three modes: Sniffer, Packet Logger, and NIDS

---

## Installation

### Ubuntu/Debian
```bash
sudo apt-get update
sudo apt-get install snort -y
```

### CentOS/RHEL
```bash
sudo yum install epel-release -y
sudo yum install snort -y
```

### From Source
```bash
# Install dependencies
sudo apt-get install -y build-essential libpcap-dev libpcre3-dev \
libdumbnet-dev bison flex zlib1g-dev liblzma-dev openssl libssl-dev

# Download and compile
wget https://www.snort.org/downloads/snort/snort-2.9.x.x.tar.gz
tar -xvzf snort-2.9.x.x.tar.gz
cd snort-2.9.x.x
./configure --enable-sourcefire
make
sudo make install
```

### Verify Installation
```bash
snort -V
```

---

## Basic Configuration

### Key Configuration Files

**Main Config**: `/etc/snort/snort.conf`

**Rules Directory**: `/etc/snort/rules/`

**Key Sections in snort.conf**:

```bash
# 1. Set network variables
ipvar HOME_NET 192.168.1.0/24
ipvar EXTERNAL_NET !$HOME_NET

# 2. Set paths
var RULE_PATH /etc/snort/rules
var SO_RULE_PATH /etc/snort/so_rules
var PREPROC_RULE_PATH /etc/snort/preproc_rules

# 3. Configure dynamic loaded libraries
dynamicpreprocessor directory /usr/local/lib/snort_dynamicpreprocessor/
dynamicengine /usr/local/lib/snort_dynamicengine/libsf_engine.so
dynamicdetection directory /usr/local/lib/snort_dynamicrules

# 4. Include classification and reference configs
include classification.config
include reference.config

# 5. Include rule files
include $RULE_PATH/local.rules
include $RULE_PATH/community.rules
```

### Minimal Working Configuration
```bash
# Test configuration validity
sudo snort -T -c /etc/snort/snort.conf
```

---

## Running Snort

### Three Operating Modes

#### 1. Sniffer Mode (Packet Capture)
```bash
# Display TCP/IP packet headers
sudo snort -v

# Display full packet data
sudo snort -vd

# Display data link layer headers
sudo snort -vde
```

#### 2. Packet Logger Mode
```bash
# Log packets to directory
sudo snort -dev -l /var/log/snort

# Log to specific directory with binary format
sudo snort -l /var/log/snort -b
```

#### 3. Network Intrusion Detection System (NIDS) Mode
```bash
# Run with config file
sudo snort -A console -q -c /etc/snort/snort.conf -i eth0

# Run in daemon mode
sudo snort -D -c /etc/snort/snort.conf -i eth0

# Run with specific rule file
sudo snort -c /etc/snort/snort.conf -l /var/log/snort -A fast
```

### Common Command Options

| Option | Description |
|--------|-------------|
| `-v` | Verbose mode (show packets on screen) |
| `-d` | Dump application layer data |
| `-e` | Display data link layer headers |
| `-i <interface>` | Specify network interface |
| `-c <config>` | Use configuration file |
| `-l <logdir>` | Log to specified directory |
| `-A <mode>` | Alert mode (fast, full, console, none) |
| `-q` | Quiet mode (suppress banner) |
| `-D` | Run as daemon |
| `-T` | Test configuration |
| `-b` | Log packets in binary format |
| `-r <file>` | Read packets from pcap file |
| `-K <mode>` | Logging mode (ascii, pcap) |

---

## Rule Syntax

### Basic Rule Structure
```
[action] [protocol] [source IP] [source port] -> [dest IP] [dest port] (rule options)
```

### Rule Actions
- **alert** - Generate alert and log packet
- **log** - Log packet only
- **pass** - Ignore packet
- **drop** - Block and log packet (IPS mode)
- **reject** - Block, log, and send reset/ICMP unreachable
- **sdrop** - Block packet silently (no log)

### Direction Operators
- **->** - Unidirectional (source to destination)
- **<>** - Bidirectional (either direction)

### Rule Options Categories

#### 1. General Options
```
msg:"Alert message text"
reference:system,id
sid:1000001
rev:1
classtype:attempted-admin
priority:1
metadata:key value
```

#### 2. Payload Detection
```
content:"string"
content:"|binary|"
nocase
depth:10
offset:5
distance:5
within:10
isdataat:50
pcre:"/regex/flags"
```

#### 3. Non-Payload Detection
```
fragbits:D
ttl:64
tos:10
id:1234
ipopts:lsrr
fragoffset:0
dsize:>100
flags:S
seq:123456
ack:654321
window:1024
itype:8
icode:0
```

#### 4. Post-Detection
```
logto:"filename"
session:printable
resp:rst_all
react:block
tag:host,3,seconds
```

### Content Matching Modifiers

| Modifier | Description |
|----------|-------------|
| `nocase` | Case insensitive match |
| `depth:N` | Search only first N bytes |
| `offset:N` | Start searching after N bytes |
| `distance:N` | Search N bytes after previous match |
| `within:N` | Search within N bytes of previous match |
| `rawbytes` | Ignore encoding |
| `fast_pattern` | Use for fast pattern matcher |
| `http_uri` | Match normalized HTTP URI |
| `http_header` | Match HTTP headers |
| `http_cookie` | Match HTTP cookies |
| `http_method` | Match HTTP method |

---

## Rule Examples

### Basic Detection Rules

#### 1. Detect ICMP Ping
```
alert icmp any any -> $HOME_NET any (msg:"ICMP Ping Detected"; itype:8; sid:1000001; rev:1;)
```

#### 2. Detect SSH Brute Force
```
alert tcp any any -> $HOME_NET 22 (msg:"Possible SSH Brute Force"; flags:S; threshold:type both, track by_src, count 5, seconds 60; sid:1000002; rev:1;)
```

#### 3. Detect SQL Injection Attempt
```
alert tcp any any -> $HOME_NET 80 (msg:"Possible SQL Injection"; flow:to_server,established; content:"union"; nocase; content:"select"; nocase; distance:0; sid:1000003; rev:1;)
```

#### 4. Detect XSS Attack
```
alert tcp any any -> $HOME_NET 80 (msg:"Possible XSS Attack"; flow:to_server,established; content:"<script>"; nocase; sid:1000004; rev:1;)
```

#### 5. Detect Port Scan (SYN Scan)
```
alert tcp any any -> $HOME_NET any (msg:"SYN Port Scan Detected"; flags:S; threshold:type threshold, track by_src, count 20, seconds 10; sid:1000005; rev:1;)
```

#### 6. Detect Suspicious User-Agent
```
alert tcp any any -> $HOME_NET 80 (msg:"Suspicious User-Agent - Nikto Scanner"; flow:to_server,established; content:"User-Agent|3A| Nikto"; nocase; sid:1000006; rev:1;)
```

#### 7. Detect Shellcode
```
alert tcp any any -> $HOME_NET any (msg:"Possible Shellcode - NOP Sled"; content:"|90 90 90 90 90 90 90 90|"; sid:1000007; rev:1;)
```

#### 8. Detect Large ICMP Packet (Ping of Death)
```
alert icmp any any -> $HOME_NET any (msg:"Large ICMP Packet - Possible DoS"; dsize:>1024; itype:8; sid:1000008; rev:1;)
```

#### 9. Detect FTP Anonymous Login
```
alert tcp any any -> $HOME_NET 21 (msg:"FTP Anonymous Login Attempt"; flow:to_server,established; content:"USER anonymous"; nocase; sid:1000009; rev:1;)
```

#### 10. Detect Outbound DNS Traffic on Non-Standard Port
```
alert udp $HOME_NET any -> any !53 (msg:"DNS Traffic on Non-Standard Port"; content:"|01 00 00 01|"; offset:2; depth:4; sid:1000010; rev:1;)
```

### Advanced Rules

#### HTTP Method Detection
```
alert tcp any any -> $HOME_NET 80 (msg:"HTTP PUT Method Detected"; flow:to_server,established; content:"PUT"; http_method; sid:1000011; rev:1;)
```

#### Regex Pattern Matching
```
alert tcp any any -> $HOME_NET 80 (msg:"Credit Card Number in URL"; flow:to_server,established; pcre:"/\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}/U"; sid:1000012; rev:1;)
```

#### Multiple Content Matches
```
alert tcp any any -> $HOME_NET 80 (msg:"WordPress Admin Login Attempt"; flow:to_server,established; content:"/wp-admin"; content:"POST"; http_method; content:"log="; content:"pwd="; sid:1000013; rev:1;)
```

#### Threshold Detection
```
alert tcp any any -> $HOME_NET 80 (msg:"HTTP Flood Detected"; flags:S; threshold:type threshold, track by_src, count 100, seconds 10; sid:1000014; rev:1;)
```

---

## Preprocessors

Preprocessors normalize and prepare packets for the detection engine.

### Common Preprocessors

#### 1. Stream5 (TCP Reassembly)
```
preprocessor stream5_global: track_tcp yes, track_udp yes, track_icmp no
preprocessor stream5_tcp: policy windows, detect_anomalies, require_3whs 180
preprocessor stream5_udp: timeout 180
```

#### 2. HTTP Inspect
```
preprocessor http_inspect: global iis_unicode_map unicode.map 1252
preprocessor http_inspect_server: server default \
    chunk_length 500000 \
    server_flow_depth 0 \
    client_flow_depth 0 \
    post_depth 65495 \
    oversize_dir_length 500 \
    max_header_length 750 \
    max_headers 100
```

#### 3. Frag3 (IP Defragmentation)
```
preprocessor frag3_global: max_frags 65536
preprocessor frag3_engine: policy windows detect_anomalies overlap_limit 10 min_fragment_length 100 timeout 180
```

#### 4. SMTP Preprocessor
```
preprocessor smtp: ports { 25 465 587 691 } \
    inspection_type stateful \
    normalize cmds \
    max_command_line_len 512 \
    max_header_line_len 1000
```

#### 5. SSH Preprocessor
```
preprocessor ssh: server_ports { 22 } \
    autodetect \
    max_client_bytes 19600 \
    max_encrypted_packets 20
```

---

## Output Options

### Alert Output Modes

#### Fast Alert
```bash
output alert_fast: /var/log/snort/alert
```

#### Full Alert
```bash
output alert_full: /var/log/snort/alert
```

#### Unified2 Output (for Barnyard2)
```bash
output unified2: filename snort.u2, limit 128
```

#### CSV Output
```bash
output alert_csv: /var/log/snort/alert.csv default
```

#### Syslog Output
```bash
output alert_syslog: LOG_AUTH LOG_ALERT
```

### Database Output
```bash
# MySQL example
output database: log, mysql, user=snort password=password dbname=snort host=localhost
```

---

## Common Use Cases

### 1. Monitor Specific Interface
```bash
sudo snort -A console -q -c /etc/snort/snort.conf -i eth0
```

### 2. Read from PCAP File
```bash
sudo snort -r capture.pcap -c /etc/snort/snort.conf -K ascii
```

### 3. Test Rules Without Running
```bash
sudo snort -T -c /etc/snort/snort.conf
```

### 4. Log to Specific Directory
```bash
sudo snort -c /etc/snort/snort.conf -l /var/log/snort/$(date +%Y%m%d)
```

### 5. Run with Custom Rules Only
```bash
sudo snort -c /etc/snort/rules/local.rules -A console -i eth0
```

### 6. Generate Traffic Statistics
```bash
sudo snort -v -i eth0 | grep -E "(TCP|UDP|ICMP)"
```

---

## Troubleshooting

### Common Issues and Solutions

#### 1. Permission Denied
```bash
# Run with sudo or add user to snort group
sudo usermod -aG snort $USER
```

#### 2. Interface Not Found
```bash
# List available interfaces
ip link show
ifconfig -a

# Specify correct interface
sudo snort -i <correct_interface>
```

#### 3. Rule Parse Errors
```bash
# Test configuration
sudo snort -T -c /etc/snort/snort.conf

# Check specific rule file
sudo snort -c /etc/snort/rules/local.rules -T
```

#### 4. No Alerts Generated
```bash
# Verify rules are loading
sudo snort -T -c /etc/snort/snort.conf | grep "rules loaded"

# Check HOME_NET is set correctly
grep "ipvar HOME_NET" /etc/snort/snort.conf

# Generate test traffic to trigger rules
ping <target>
```

#### 5. High CPU Usage
```bash
# Reduce rule complexity
# Disable unnecessary preprocessors
# Use BPF filters to reduce traffic
sudo snort -c /etc/snort/snort.conf -i eth0 "not port 22"
```

### Log File Locations
```bash
# Default alert file
/var/log/snort/alert

# Packet logs
/var/log/snort/snort.log.*

# Unified2 logs
/var/log/snort/snort.u2.*
```

### Checking Snort Status
```bash
# If running as service
sudo systemctl status snort

# Check running processes
ps aux | grep snort

# Check listening ports
sudo netstat -tulpn | grep snort
```

---

## Best Practices

1. **Keep Rules Updated** - Regularly update community and emerging threat rules
2. **Tune False Positives** - Adjust thresholds and suppress noisy rules
3. **Use Variables** - Define network variables in snort.conf for easier management
4. **Enable Relevant Preprocessors** - Only enable preprocessors you need
5. **Monitor Performance** - Watch CPU and memory usage
6. **Rotate Logs** - Implement log rotation to prevent disk space issues
7. **Test Before Production** - Always test new rules in a development environment
8. **Document Custom Rules** - Add clear msg strings and maintain rule documentation
9. **Use Barnyard2** - For better performance, use Barnyard2 to process unified2 output
10. **Backup Configuration** - Regularly backup snort.conf and custom rules

---

## Quick Reference Card

```
# Start Snort NIDS
sudo snort -A console -q -c /etc/snort/snort.conf -i eth0

# Test configuration
sudo snort -T -c /etc/snort/snort.conf

# Run in daemon mode
sudo snort -D -c /etc/snort/snort.conf -i eth0

# Read pcap file
sudo snort -r file.pcap -c /etc/snort/snort.conf

# Display packets (sniffer mode)
sudo snort -vde

# Rule syntax
alert tcp any any -> $HOME_NET 80 (msg:"Test"; content:"test"; sid:1000001;)

# View logs
tail -f /var/log/snort/alert

# Stop Snort daemon
sudo kill $(cat /var/run/snort_eth0.pid)
```

---

## Additional Resources

- **Official Documentation**: https://www.snort.org/documents
- **Rule Writing Guide**: https://docs.snort.org/rules/
- **Community Rules**: https://www.snort.org/downloads/#rule-downloads
- **Snort Users Manual**: https://www.snort.org/documents/snort-users-manual

---

*This guide covers Snort 2.x and Snort 3.x basics. Always refer to official documentation for version-specific features.*
