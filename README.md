# 🔐 Secrets Management & Security Automation

![Security](https://img.shields.io/badge/Security-DevSecOps-red?logo=amazonaws)
![Compliance](https://img.shields.io/badge/Compliance-CIS%20AWS-blue)
![OWASP](https://img.shields.io/badge/OWASP-A02%3A2021-orange)
![License](https://img.shields.io/badge/License-MIT-green)

Solução completa de gerenciamento de segredos na AWS eliminando credenciais hardcoded — um dos problemas mais críticos da **OWASP Top 10 (A02:2021 — Cryptographic Failures)**. Implementa rotação automática de secrets, criptografia com CMK, auditoria completa e alertas de segurança.

---

## 🎯 Proposta de Valor

**Problema**: Credenciais hardcoded em código-fonte são a causa raiz de **80% dos vazamentos de dados em cloud** (Verizon DBIR 2023).

**Solução**: AWS Secrets Manager + KMS CMK + CloudTrail + rotação automática a cada 30 dias.

```
ANTES (inseguro):
  DB_PASSWORD = "MinhaS3nh@123"  # ← no código = no GitHub = comprometido

DEPOIS (seguro):
  secret = get_secret("prod/db/password")  # ← busca em tempo real, auditado
```

---

## 🏗️ Arquitetura

```
  ┌─────────────────────────────────────────────────────────────────────┐
  │                         AWS Cloud                                    │
  │                                                                      │
  │  ┌─────────────────┐                                                │
  │  │  Application    │                                                │
  │  │  (Lambda/EC2/   │─────────────────────────────────┐             │
  │  │   ECS/etc.)     │                                 │             │
  │  └─────────────────┘                                 ▼             │
  │                                           ┌─────────────────────┐  │
  │                                           │  Secrets Manager    │  │
  │                                           │                     │  │
  │                                           │  ┌───────────────┐  │  │
  │                                           │  │prod/db/pass   │  │  │
  │                                           │  │prod/api/key   │  │  │
  │                                           │  │prod/jwt/secret│  │  │
  │                                           │  └───────┬───────┘  │  │
  │                                           └──────────┼──────────┘  │
  │                                                      │ encrypted   │
  │                                                      ▼             │
  │                                           ┌─────────────────────┐  │
  │                                           │   KMS CMK           │  │
  │                                           │  (Customer Managed  │  │
  │                                           │   Key + rotation    │  │
  │                                           │   365 days)         │  │
  │                                           └─────────────────────┘  │
  │                                                                      │
  │  ┌─────────────────────────────────────────────────────────────┐   │
  │  │             Auto Rotation (every 30 days)                    │   │
  │  │                                                              │   │
  │  │  Secrets Manager ──triggers──► Lambda Rotator               │   │
  │  │                                     │                        │   │
  │  │                        ┌────────────┼────────────┐          │   │
  │  │                        ▼            ▼            ▼          │   │
  │  │              Step 1:        Step 2:      Step 3:     Step 4: │   │
  │  │              createSecret   setSecret    testSecret  finishSecret│
  │  │              (AWSPENDING)   (update DB)  (test conn) (→CURRENT)  │
  │  └─────────────────────────────────────────────────────────────┘   │
  │                                                                      │
  │  ┌──────────────────┐    ┌──────────────────┐  ┌────────────────┐  │
  │  │    CloudTrail    │    │  CloudWatch Alarm  │  │   S3 Bucket   │  │
  │  │  (audit every    │    │  (alert if secret  │  │  (audit logs  │  │
  │  │   access logged) │    │   accessed outside │  │   encrypted   │  │
  │  │                  │    │   business hours)  │  │   SSE-KMS)    │  │
  │  └──────────────────┘    └──────────────────┘  └────────────────┘  │
  └─────────────────────────────────────────────────────────────────────┘
```

---

## ✅ Features de Segurança

- [x] Secrets criptografados com KMS CMK (Customer Managed Key)
- [x] Rotação automática a cada 30 dias (4-step Lambda rotator)
- [x] Zero credenciais em variáveis de ambiente ou código
- [x] CloudTrail audit log de cada acesso ao secret
- [x] Alerta automático se secret acessado fora do horário comercial
- [x] Resource policy restringindo acesso por tag/role
- [x] Versioning automático de secrets (AWSCURRENT / AWSPREVIOUS / AWSPENDING)
- [x] VPC Endpoint para acesso privado (sem tráfego pela internet)
- [x] Bucket policy negando upload sem SSE-KMS
- [x] Script de auditoria automatizado (segurança proativa)
- [x] Rotação de KMS CMK a cada 365 dias (automática)
- [x] Replicação cross-region para disaster recovery

---

## 🛡️ Compliance

| Framework             | Controle Atendido                                      |
|-----------------------|--------------------------------------------------------|
| CIS AWS Benchmark     | 2.1 — Avoid the use of root account                   |
| CIS AWS Benchmark     | 3.x — Logging                                         |
| OWASP A02:2021        | Cryptographic Failures — secrets nunca em texto claro |
| OWASP A05:2021        | Security Misconfiguration — buckets privados          |
| PCI DSS               | Req 8.2 — Credential management                       |
| SOC 2                 | CC6.1 — Logical access security                       |

---

## 🔄 Como Funciona a Rotação Automática

O AWS Secrets Manager invoca a Lambda Rotator em 4 etapas obrigatórias:

```
Dia 0 (rotação agendada)
  │
  ├── Step 1: createSecret
  │     Gera nova senha forte → salva com staging label AWSPENDING
  │
  ├── Step 2: setSecret
  │     Aplica nova senha no recurso (ex: ALTER USER no RDS)
  │
  ├── Step 3: testSecret
  │     Testa conexão com AWSPENDING → confirma que a nova senha funciona
  │
  └── Step 4: finishSecret
        Move AWSPENDING → AWSCURRENT
        Move AWSCURRENT → AWSPREVIOUS (mantido por 1 hora para rollback)

Resultado: rotação zero-downtime, aplicação nunca percebe
```

---

## 📊 Auditoria — CloudTrail

Todos os acessos a secrets são registrados:

```json
{
  "eventTime": "2026-04-24T14:23:11Z",
  "eventSource": "secretsmanager.amazonaws.com",
  "eventName": "GetSecretValue",
  "userIdentity": {
    "type": "AssumedRole",
    "arn": "arn:aws:sts::123456789:assumed-role/prod-app-role/i-abc123"
  },
  "requestParameters": {
    "secretId": "prod/db/password",
    "versionStage": "AWSCURRENT"
  }
}
```

---

## 🚨 Alertas de Segurança

| Evento                                      | Alerta                    |
|---------------------------------------------|---------------------------|
| Secret acessado às 2h da manhã              | CloudWatch Alarm → SNS    |
| 3+ acessos ao mesmo secret em 1 minuto      | CloudWatch Alarm → SNS    |
| Rotação falhou                              | CloudWatch Alarm → SNS    |
| Bucket público detectado                    | script de auditoria       |
| IAM access key > 90 dias                   | script de auditoria       |
| Security group com porta 22 aberta (0/0)   | script de auditoria       |

---

## 🚀 Deploy

```bash
# Deploy da infraestrutura de secrets
aws cloudformation deploy \
  --template-file template.yaml \
  --stack-name secrets-management \
  --capabilities CAPABILITY_IAM CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    Environment=prod \
    AlertEmail=security@empresa.com \
    DBHost=mydb.cluster.us-east-1.rds.amazonaws.com

# Verificar secrets criados
aws secretsmanager list-secrets \
  --filter Key=tag-key,Values=Environment Key=tag-value,Values=prod

# Testar rotação manual
aws secretsmanager rotate-secret \
  --secret-id prod/db/password
```

---

## 🧑‍💻 Usar Secrets na Aplicação

```python
import boto3
import json

def get_secret(secret_name: str) -> dict:
    client = boto3.client("secretsmanager")
    response = client.get_secret_value(SecretId=secret_name)
    return json.loads(response["SecretString"])

# Uso seguro
db_creds = get_secret("prod/db/password")
conn = psycopg2.connect(
    host=db_creds["host"],
    user=db_creds["username"],
    password=db_creds["password"],
    database=db_creds["dbname"],
)
```

---

## 🔍 Executar Auditoria de Segurança

```bash
chmod +x scripts/security_audit.sh
./scripts/security_audit.sh --profile prod --output /tmp/security-report.json

# Relatório gerado em /tmp/security-report.json:
# {
#   "timestamp": "2026-04-24T14:00:00Z",
#   "public_buckets": [],
#   "secrets_without_rotation": [...],
#   "old_access_keys": [...],
#   "open_ssh_security_groups": [],
#   "summary": {"critical": 0, "high": 1, "medium": 2}
# }
```
