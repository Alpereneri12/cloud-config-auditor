# Cloud Config Auditor

AWS hesabındaki riskli yapılandırmaları (herkese açık S3 bucket'ları, geniş izinli kullanıcılar, açık portlar vb.) CIS Benchmark kurallarına göre tarayan, bulguları risk seviyesine göre raporlayan Python aracı. Araç yalnızca **okuma** yapar, hesapta hiçbir şeyi değiştirmez.

> Bu README proje ilerledikçe rapora dönüştürülecek (amaç, mimari, kurulum, sonuçlar, maliyet, yapay zekâ kullanım beyanı).

## Mimari

```mermaid
flowchart LR
    subgraph local["Geliştirici bilgisayarı"]
        CLI["CLI<br/>python -m auditor"] --> ENG["Engine"]
        ENG --> RULES["8 kural<br/>(auditor/rules)"]
        ENG --> REP["Reporter"]
        REP --> OUT["Konsol / JSON / HTML"]
        TF["Terraform<br/>(testenv)"]
    end

    subgraph aws["AWS hesabı"]
        S3["S3"]
        EC2["EC2 güvenlik grupları"]
        EBS["EBS diskleri"]
        IAM["IAM"]
        CT["CloudTrail"]
        RDS["RDS"]
    end

    RULES -- "boto3, yalnızca okuma<br/>(cloud-auditor)" --> aws
    TF -- "kasıtlı açık kaynaklar kurar<br/>(terraform-deployer)" --> aws
```

İki ayrı IAM kullanıcısı vardır: tarama yapan `cloud-auditor` yalnızca okuyabilir, test ortamını kuran `terraform-deployer` geçicidir ve iş bitince silinir.

| Parça | Dosya | Görev |
|---|---|---|
| Model | `auditor/models.py` | `Finding`, `Severity` |
| Kural tabanı | `auditor/rules/base.py` | Her kuralın miras aldığı sınıf |
| Kurallar | `auditor/rules/*.py` | Tek bir CIS kontrolü = tek bir dosya |
| Engine | `auditor/engine.py` | Tüm kuralları çalıştırır, hatalı kuralı raporlar ama taramayı durdurmaz |
| Reporter | `auditor/reporter.py` | Konsol ve JSON çıktısı |
| CLI | `auditor/cli.py` | `python -m auditor` |

## Kurulum

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
aws configure --profile cloud-auditor
```

Aracın IAM kullanıcısına yalnızca `SecurityAudit` ve `ViewOnlyAccess` politikaları verilir (en az yetki ilkesi). Erişim anahtarları asla depoya eklenmez.

## Kullanım

```bash
python -m auditor --profile cloud-auditor
python -m auditor --profile cloud-auditor --format json --output reports/scan.json
python -m auditor --profile cloud-auditor --format html --output reports/scan.html
```

Bulgu varsa çıkış kodu 1 olur (CI hattında kapı olarak kullanılabilir).

## Test

```bash
pytest
```

Testler `moto` ile sahte AWS üzerinde çalışır, gerçek hesaba dokunmaz.

## Kurallar

| ID | Kural | Seviye | CIS |
|---|---|---|---|
| S3-001 | S3 bucket public erişimi engellemiyor | CRITICAL | 2.1.4 |
| EC2-001 | Güvenlik grubu SSH (22) portunu herkese açıyor | CRITICAL | 5.2 |
| EC2-002 | Güvenlik grubu RDP (3389) portunu herkese açıyor | CRITICAL | 5.2 |
| EBS-001 | EBS diski şifrelenmemiş | HIGH | 2.2.1 |
| IAM-001 | Root kullanıcının access key'i var | CRITICAL | 1.4 |
| CT-001 | CloudTrail aktivite kaydı tutmuyor | HIGH | 3.1 |
| RDS-001 | RDS veritabanı herkese açık | CRITICAL | 2.3.3 |
| IAM-002 | IAM access key 90 günden eski | MEDIUM | 1.14 |

## Yapay zekâ kullanım beyanı

_Doldurulacak._
