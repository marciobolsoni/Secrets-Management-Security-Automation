#!/usr/bin/env bash
# security_audit.sh — AWS Security Audit Script
# DVA-C02 Portfolio Project 04 — Secrets Management
#
# Checks for common security misconfigurations:
#   1. Public S3 buckets
#   2. Secrets without rotation enabled
#   3. IAM users with access keys older than 90 days
#   4. Security groups allowing SSH from anywhere (0.0.0.0/0)
#   5. KMS keys without rotation enabled
#
# Usage:
#   ./security_audit.sh [--profile PROFILE] [--region REGION] [--output FILE]
#
# Output: JSON report with findings categorized by severity

set -euo pipefail

# ──────────────────────────────────────────────
# Defaults
# ──────────────────────────────────────────────
AWS_PROFILE="${AWS_PROFILE:-default}"
AWS_REGION="${AWS_REGION:-us-east-1}"
OUTPUT_FILE="${OUTPUT_FILE:-/tmp/security-audit-$(date +%Y%m%d-%H%M%S).json}"
MAX_KEY_AGE_DAYS=90

# ──────────────────────────────────────────────
# Parse arguments
# ──────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --profile)  AWS_PROFILE="$2";  shift 2 ;;
        --region)   AWS_REGION="$2";   shift 2 ;;
        --output)   OUTPUT_FILE="$2";  shift 2 ;;
        --help)
            echo "Usage: $0 [--profile PROFILE] [--region REGION] [--output FILE]"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1"
            exit 1
            ;;
    esac
done

# ──────────────────────────────────────────────
# Logging
# ──────────────────────────────────────────────
log()  { echo "[$(date +%H:%M:%S)] $*" >&2; }
pass() { echo "[$(date +%H:%M:%S)] PASS  $*" >&2; }
warn() { echo "[$(date +%H:%M:%S)] WARN  $*" >&2; }
fail() { echo "[$(date +%H:%M:%S)] FAIL  $*" >&2; }

AWS_CMD="aws --profile $AWS_PROFILE --region $AWS_REGION --output json"

log "=== AWS Security Audit ==="
log "Profile: $AWS_PROFILE | Region: $AWS_REGION"
log "Output:  $OUTPUT_FILE"
log ""

# Initialize findings arrays
PUBLIC_BUCKETS="[]"
SECRETS_NO_ROTATION="[]"
OLD_ACCESS_KEYS="[]"
OPEN_SSH_SGS="[]"
KMS_NO_ROTATION="[]"

# ──────────────────────────────────────────────
# Check 1: Public S3 Buckets
# ──────────────────────────────────────────────
log "--- Check 1: Public S3 Buckets ---"
PUBLIC_BUCKETS_TEMP="[]"

BUCKETS=$(${AWS_CMD} s3api list-buckets --query 'Buckets[].Name' 2>/dev/null || echo "[]")
BUCKET_COUNT=$(echo "$BUCKETS" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))" 2>/dev/null || echo 0)
log "Checking $BUCKET_COUNT buckets..."

if [[ $BUCKET_COUNT -gt 0 ]]; then
    while IFS= read -r bucket; do
        bucket=$(echo "$bucket" | tr -d '"')
        [[ -z "$bucket" ]] && continue

        # Check public access block configuration
        BLOCK_CONFIG=$(${AWS_CMD} s3api get-public-access-block \
            --bucket "$bucket" 2>/dev/null || echo '{}')

        BLOCK_ALL=$(echo "$BLOCK_CONFIG" | python3 -c "
import json, sys
data = json.load(sys.stdin)
cfg = data.get('PublicAccessBlockConfiguration', {})
all_blocked = (
    cfg.get('BlockPublicAcls', False) and
    cfg.get('BlockPublicPolicy', False) and
    cfg.get('IgnorePublicAcls', False) and
    cfg.get('RestrictPublicBuckets', False)
)
print('true' if all_blocked else 'false')
" 2>/dev/null || echo "false")

        if [[ "$BLOCK_ALL" == "false" ]]; then
            fail "Public bucket found: $bucket"
            FINDING=$(python3 -c "
import json
print(json.dumps({
    'bucket': '$bucket',
    'severity': 'CRITICAL',
    'finding': 'S3 bucket does not have all public access block settings enabled',
    'recommendation': 'Enable BlockPublicAcls, BlockPublicPolicy, IgnorePublicAcls, RestrictPublicBuckets',
    'cis_control': 'CIS 2.1.5'
}))
")
            PUBLIC_BUCKETS_TEMP=$(echo "$PUBLIC_BUCKETS_TEMP" | python3 -c "
import json, sys
lst = json.load(sys.stdin)
lst.append($FINDING)
print(json.dumps(lst))
")
        else
            pass "Bucket $bucket is not publicly accessible"
        fi
    done < <(echo "$BUCKETS" | python3 -c "import json,sys; [print(b) for b in json.load(sys.stdin)]" 2>/dev/null)
fi

PUBLIC_BUCKETS="$PUBLIC_BUCKETS_TEMP"

# ──────────────────────────────────────────────
# Check 2: Secrets without Rotation Enabled
# ──────────────────────────────────────────────
log "--- Check 2: Secrets Manager Rotation ---"
SECRETS_NO_ROTATION_TEMP="[]"

SECRETS=$(${AWS_CMD} secretsmanager list-secrets \
    --query 'SecretList[].{Name:Name,ARN:ARN,RotationEnabled:RotationEnabled,LastRotatedDate:LastRotatedDate}' \
    2>/dev/null || echo "[]")

SECRETS_COUNT=$(echo "$SECRETS" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))" 2>/dev/null || echo 0)
log "Checking $SECRETS_COUNT secrets..."

if [[ $SECRETS_COUNT -gt 0 ]]; then
    echo "$SECRETS" | python3 -c "
import json, sys, datetime
secrets = json.load(sys.stdin)
no_rotation = []
for s in secrets:
    if not s.get('RotationEnabled', False):
        no_rotation.append({
            'secretName': s['Name'],
            'secretArn': s['ARN'],
            'severity': 'HIGH',
            'finding': 'Secret does not have automatic rotation enabled',
            'recommendation': 'Enable rotation with a Lambda rotator function',
            'cis_control': 'CIS 9.2'
        })
print(json.dumps(no_rotation))
" > /tmp/secrets_no_rotation.json 2>/dev/null || echo "[]" > /tmp/secrets_no_rotation.json

    SECRETS_NO_ROTATION=$(cat /tmp/secrets_no_rotation.json)
    NO_ROT_COUNT=$(echo "$SECRETS_NO_ROTATION" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))" 2>/dev/null || echo 0)

    if [[ $NO_ROT_COUNT -gt 0 ]]; then
        fail "$NO_ROT_COUNT secret(s) without rotation enabled"
    else
        pass "All secrets have rotation enabled"
    fi
fi

# ──────────────────────────────────────────────
# Check 3: IAM Access Keys Older Than 90 Days
# ──────────────────────────────────────────────
log "--- Check 3: IAM Access Key Age (> ${MAX_KEY_AGE_DAYS} days) ---"
OLD_ACCESS_KEYS_TEMP="[]"

USERS=$(${AWS_CMD} iam list-users --query 'Users[].UserName' 2>/dev/null || echo "[]")
USER_COUNT=$(echo "$USERS" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))" 2>/dev/null || echo 0)
log "Checking access keys for $USER_COUNT IAM users..."

while IFS= read -r username; do
    username=$(echo "$username" | tr -d '"')
    [[ -z "$username" ]] && continue

    KEYS=$(${AWS_CMD} iam list-access-keys \
        --user-name "$username" \
        --query 'AccessKeyMetadata[?Status==`Active`].{KeyId:AccessKeyId,Created:CreateDate}' \
        2>/dev/null || echo "[]")

    FINDING=$(echo "$KEYS" | python3 -c "
import json, sys
from datetime import datetime, timezone, timedelta

keys = json.load(sys.stdin)
threshold = datetime.now(timezone.utc) - timedelta(days=$MAX_KEY_AGE_DAYS)
old_keys = []

for key in keys:
    created_str = key['Created'].replace('Z', '+00:00')
    try:
        created = datetime.fromisoformat(created_str)
    except ValueError:
        continue
    
    age_days = (datetime.now(timezone.utc) - created).days
    if age_days > $MAX_KEY_AGE_DAYS:
        old_keys.append({
            'username': '$username',
            'keyId': key['KeyId'][:8] + '****',
            'ageDays': age_days,
            'severity': 'HIGH',
            'finding': f'Access key is {age_days} days old (threshold: $MAX_KEY_AGE_DAYS days)',
            'recommendation': 'Rotate or deactivate this access key immediately',
            'cis_control': 'CIS 1.14'
        })

print(json.dumps(old_keys))
" 2>/dev/null || echo "[]")

    COUNT=$(echo "$FINDING" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))" 2>/dev/null || echo 0)
    if [[ $COUNT -gt 0 ]]; then
        fail "User $username has $COUNT old access key(s)"
        OLD_ACCESS_KEYS_TEMP=$(python3 -c "
import json
a = $OLD_ACCESS_KEYS_TEMP
b = $FINDING
print(json.dumps(a + b))
" 2>/dev/null || echo "$OLD_ACCESS_KEYS_TEMP")
    fi
done < <(echo "$USERS" | python3 -c "import json,sys; [print(u) for u in json.load(sys.stdin)]" 2>/dev/null)

OLD_ACCESS_KEYS="$OLD_ACCESS_KEYS_TEMP"

# ──────────────────────────────────────────────
# Check 4: Security Groups with SSH Open to 0.0.0.0/0
# ──────────────────────────────────────────────
log "--- Check 4: Security Groups — Port 22 open to 0.0.0.0/0 ---"

OPEN_SSH_SGS=$(${AWS_CMD} ec2 describe-security-groups \
    --filters \
        "Name=ip-permission.from-port,Values=22" \
        "Name=ip-permission.to-port,Values=22" \
        "Name=ip-permission.cidr,Values=0.0.0.0/0" \
    --query 'SecurityGroups[].{
        GroupId:GroupId,
        GroupName:GroupName,
        VpcId:VpcId,
        Description:Description
    }' 2>/dev/null | python3 -c "
import json, sys
sgs = json.load(sys.stdin)
findings = []
for sg in sgs:
    findings.append({
        'securityGroupId': sg['GroupId'],
        'securityGroupName': sg['GroupName'],
        'vpcId': sg.get('VpcId', 'N/A'),
        'severity': 'CRITICAL',
        'finding': 'Security group allows SSH (port 22) from 0.0.0.0/0 (any IPv4)',
        'recommendation': 'Restrict SSH to specific CIDR or use AWS Systems Manager Session Manager instead',
        'cis_control': 'CIS 5.2'
    })
print(json.dumps(findings))
" 2>/dev/null || echo "[]")

SSH_COUNT=$(echo "$OPEN_SSH_SGS" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))" 2>/dev/null || echo 0)
if [[ $SSH_COUNT -gt 0 ]]; then
    fail "$SSH_COUNT security group(s) with SSH open to 0.0.0.0/0"
else
    pass "No security groups with SSH open to 0.0.0.0/0"
fi

# ──────────────────────────────────────────────
# Check 5: KMS Keys without Rotation
# ──────────────────────────────────────────────
log "--- Check 5: KMS Key Rotation ---"

KMS_KEYS=$(${AWS_CMD} kms list-keys --query 'Keys[].KeyId' 2>/dev/null || echo "[]")
KMS_COUNT=$(echo "$KMS_KEYS" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))" 2>/dev/null || echo 0)
log "Checking $KMS_COUNT KMS keys..."

KMS_NO_ROTATION_TEMP="[]"
while IFS= read -r key_id; do
    key_id=$(echo "$key_id" | tr -d '"')
    [[ -z "$key_id" ]] && continue

    ROTATION=$(${AWS_CMD} kms get-key-rotation-status \
        --key-id "$key_id" \
        --query 'KeyRotationEnabled' 2>/dev/null || echo "false")

    KEY_META=$(${AWS_CMD} kms describe-key \
        --key-id "$key_id" \
        --query 'KeyMetadata.{Manager:KeyManager,State:KeyState,Spec:KeySpec}' \
        2>/dev/null || echo '{}')

    IS_CUSTOMER=$(echo "$KEY_META" | python3 -c "
import json,sys
m = json.load(sys.stdin)
print('true' if m.get('Manager') == 'CUSTOMER' and m.get('State') == 'Enabled' else 'false')
" 2>/dev/null || echo "false")

    if [[ "$IS_CUSTOMER" == "true" && "$ROTATION" == "false" ]]; then
        fail "KMS key $key_id does not have rotation enabled"
        KMS_NO_ROTATION_TEMP=$(echo "$KMS_NO_ROTATION_TEMP" | python3 -c "
import json, sys
lst = json.load(sys.stdin)
lst.append({
    'keyId': '$key_id',
    'severity': 'MEDIUM',
    'finding': 'Customer-managed KMS key does not have annual rotation enabled',
    'recommendation': 'Enable automatic key rotation with aws kms enable-key-rotation',
    'cis_control': 'CIS 3.7'
})
print(json.dumps(lst))
")
    fi
done < <(echo "$KMS_KEYS" | python3 -c "import json,sys; [print(k) for k in json.load(sys.stdin)]" 2>/dev/null)

KMS_NO_ROTATION="$KMS_NO_ROTATION_TEMP"

# ──────────────────────────────────────────────
# Generate JSON Report
# ──────────────────────────────────────────────
log ""
log "--- Generating report ---"

python3 << PYEOF
import json
from datetime import datetime, timezone

public_buckets = $PUBLIC_BUCKETS
secrets_no_rotation = $SECRETS_NO_ROTATION
old_access_keys = $OLD_ACCESS_KEYS
open_ssh_sgs = $OPEN_SSH_SGS
kms_no_rotation = $KMS_NO_ROTATION

all_findings = public_buckets + secrets_no_rotation + old_access_keys + open_ssh_sgs + kms_no_rotation

critical = sum(1 for f in all_findings if f.get('severity') == 'CRITICAL')
high     = sum(1 for f in all_findings if f.get('severity') == 'HIGH')
medium   = sum(1 for f in all_findings if f.get('severity') == 'MEDIUM')
low      = sum(1 for f in all_findings if f.get('severity') == 'LOW')

report = {
    "reportMetadata": {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "awsProfile": "$AWS_PROFILE",
        "awsRegion": "$AWS_REGION",
        "auditVersion": "1.0.0",
        "checksPerformed": 5
    },
    "summary": {
        "totalFindings": len(all_findings),
        "bySeverity": {
            "CRITICAL": critical,
            "HIGH": high,
            "MEDIUM": medium,
            "LOW": low
        },
        "overallRisk": "CRITICAL" if critical > 0 else ("HIGH" if high > 0 else ("MEDIUM" if medium > 0 else "LOW"))
    },
    "findings": {
        "publicS3Buckets": public_buckets,
        "secretsWithoutRotation": secrets_no_rotation,
        "oldIAMAccessKeys": old_access_keys,
        "openSSHSecurityGroups": open_ssh_sgs,
        "kmsKeysWithoutRotation": kms_no_rotation
    }
}

with open("$OUTPUT_FILE", "w") as f:
    json.dump(report, f, indent=2, default=str)

print(f"\n{'='*60}")
print(f"  SECURITY AUDIT REPORT")
print(f"{'='*60}")
print(f"  Total findings: {len(all_findings)}")
print(f"  CRITICAL: {critical}")
print(f"  HIGH:     {high}")
print(f"  MEDIUM:   {medium}")
print(f"  LOW:      {low}")
print(f"{'='*60}")
print(f"  Report saved to: $OUTPUT_FILE")
print(f"{'='*60}\n")
PYEOF

log "Audit complete."
