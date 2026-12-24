# Cloud Config Auditor

AWS hesabındaki riskli yapılandırmaları (herkese açık S3 bucket'ları, internete açık yönetim portları, şifresiz diskler vb.) CIS AWS Foundations Benchmark kurallarına göre tarayan ve bulguları risk seviyesine göre raporlayan Python aracı.

**Öğrenci:** Alperen Eri / 231118066 · **Ders projesi:** Bulut Bilişim, Proje 21 (Bulut yapılandırma denetleyicisi)

> **TASLAK NOTU (teslim öncesi silinecek):** Kalan `[DOLDUR]` yerleri: CIS Benchmark sürümü (Bölüm 6) ve aracın konsol çıktısı görüntüsü (Bölüm 7). Metnin tamamı öğrencinin kendi cümleleriyle gözden geçirilmelidir.

---

## 1. Amaç

Bulut hesaplarındaki veri sızıntılarının önemli bir kısmı yazılım açığından değil, **yanlış yapılandırmadan** doğar: herkese açık bırakılmış bir bucket, internete açık bir SSH portu, kayıt tutmayan bir hesap. Bu hataları elle bulmak yavaş ve hataya açıktır.

Bu projenin amacı, bir AWS hesabını **salt okunur** biçimde tarayıp bu tür hataları otomatik bulan, her bulguyu risk seviyesiyle (CRITICAL / HIGH / MEDIUM / LOW) ve çözüm önerisiyle raporlayan bir araç geliştirmek ve aracın doğru çalıştığını **kasıtlı olarak bozulmuş bir test ortamında** göstermektir.

Araç hesapta hiçbir şeyi değiştirmez; yalnızca okur ve raporlar.

## 2. Mimari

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

| Parça | Dosya | Görev |
|---|---|---|
| Model | `auditor/models.py` | `Finding` ve `Severity` veri yapıları |
| Kural tabanı | `auditor/rules/base.py` | Her kuralın miras aldığı soyut sınıf |
| Kurallar | `auditor/rules/*.py` | Bir CIS kontrolü = bir dosya |
| Engine | `auditor/engine.py` | Tüm kuralları çalıştırır, bulguları sıralar. Bir kural hata verirse (ör. yetki yok) taramayı durdurmaz, hatayı raporda gösterir |
| Reporter | `auditor/reporter.py` | Konsol, JSON ve HTML çıktısı |
| CLI | `auditor/cli.py` | Komut satırı arayüzü (`python -m auditor`) |

**Tasarım kararları**

- **Kural = sınıf:** Yeni bir kural eklemek için tek bir dosya yazılır ve `auditor/rules/__init__.py` içine kaydedilir. Diğer kodlara dokunulmaz.
- **Hata yalıtımı:** Bir kuralın çökmesi diğerlerini etkilemez, eksik kalan kural raporda görünür. Sessizce atlanmaz.
- **Bulgu varsa çıkış kodu 1:** Araç bir CI hattında "kapı" olarak kullanılabilir.

## 3. Kullanılan bulut servisleri

| Servis | Ne için |
|---|---|
| IAM | İki ayrı kullanıcı: tarayıcı (`cloud-auditor`) ve kurulum (`terraform-deployer`). Kullanıcı ve access key yaşı kontrolü |
| S3 | Bucket "Block Public Access" ayarları |
| EC2 | Güvenlik grubu kuralları (tüm bölgelerde) |
| EBS | Disk şifreleme durumu (tüm bölgelerde) |
| RDS | Veritabanının herkese açık olup olmadığı (tüm bölgelerde) |
| CloudTrail | Hesapta aktif bir kayıt (trail) olup olmadığı |
| AWS Budgets | Sıfır harcama bütçe uyarısı |

Altyapı kurulumu için Terraform kullanıldı. Araç Python ve `boto3` ile yazıldı.

## 4. Kurulum

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
aws configure --profile cloud-auditor
```

Aracın IAM kullanıcısına yalnızca AWS'nin hazır `SecurityAudit` ve `ViewOnlyAccess` politikaları verilmiştir (en az yetki ilkesi). **Erişim anahtarları depoya eklenmez** (`.gitignore` ile korunur).

## 5. Kullanım

```bash
python -m auditor --profile cloud-auditor
python -m auditor --profile cloud-auditor --format json --output reports/scan.json
python -m auditor --profile cloud-auditor --format html --output reports/scan.html
```

Birim testleri (`moto` ile sahte AWS, gerçek hesaba dokunmaz):

```bash
pytest
```

## 6. Kurallar ve risk seviyesi gerekçeleri

Seviyeler tek bir ölçüye göre verildi: **doğrudan internetten erişim sağlayan veya tek başına hesabı ele geçirtebilen** hatalar CRITICAL; saldırıyı fark etmeyi veya sonradan zarar vermeyi sağlayan eksikler HIGH; başka bir olayla birleşince tehlikeli olanlar MEDIUM.

| ID | Kural | Seviye | CIS* | Gerekçe |
|---|---|---|---|---|
| S3-001 | Bucket "Block Public Access" tam açık değil | CRITICAL | 2.1.4 | Bucket herkese açıldığında içindeki veri internetten okunabilir. Doğrudan internet erişimi sağladığı için CRITICAL. |
| EC2-001 | SSH (22) herkese açık | CRITICAL | 5.2 | Yönetim portu doğrudan internete açık; saldırgan ek bir ön koşul olmadan şifre deneyebilir. |
| EC2-002 | RDP (3389) herkese açık | CRITICAL | 5.2 | EC2-001 ile aynı mantık: Windows uzak masaüstü portu internete açık. |
| IAM-001 | Root kullanıcının access key'i var | CRITICAL | 1.4 | Anahtar sızarsa saldırgan başka hiçbir şeye ihtiyaç duymadan hesabın tamamını ele geçirir ve hiçbir şey onu kısıtlamaz. |
| RDS-001 | Veritabanı herkese açık | CRITICAL | 2.3.3 | Veritabanına internetten bağlanma denemesi yapılabilir. Zayıf şifre veya açık güvenlik grubuyla birleşince veri çalınır. Doğrudan internet erişimi sağladığı için CRITICAL. |
| EBS-001 | Şifresiz EBS diski | HIGH | 2.2.1 | Disk veya anlık görüntüsü (snapshot) çalınır ya da yanlışlıkla paylaşılırsa veri düz metin okunur. CRITICAL değil, çünkü saldırganın önce diske ulaşması gerekir. |
| CT-001 | CloudTrail kayıt tutmuyor | HIGH | 3.1 | Saldırıyı başlatmaz ama iz bırakmaz; saldırıdan sonra ne olduğu anlaşılamaz. |
| IAM-002 | Access key 90 günden eski | MEDIUM | 1.14 | Eski anahtar tek başına saldırı başlatmaz. Sızmışsa, değiştirilmediği sürece sonsuza kadar kullanılabilir. |

\* CIS numaraları kullanılan Benchmark sürümüne göre farklı olabilir. [DOLDUR: kullandığın CIS AWS Foundations sürümüne göre numaraları doğrula.]

## 7. Test ortamı ve sonuçlar

Aracı doğrulamak için `testenv/` klasöründeki Terraform koduyla hesapta **kasıtlı olarak hatalı kaynaklar** kuruldu. Hiçbir gerçek veri açığa çıkmaz: bucket boştur, güvenlik grubu hiçbir makineye bağlı değildir, disk boştur.

| Kurulan kaynak | Yakalanması beklenen kural |
|---|---|
| S3 bucket, Block Public Access kapalı | S3-001 |
| Güvenlik grubu, 22 herkese açık | EC2-001 |
| Aynı grupta 3389 herkese açık | EC2-002 |
| Şifresiz 1 GB EBS diski | EBS-001 |
| (kaynak yok, yeni hesapta CloudTrail kapalıdır) | CT-001 |

**Önce (temiz hesap): 1 bulgu**

```
[HIGH] CT-001 account
    No CloudTrail trail is actively logging, so after an attack there would be no record of what the attacker did.

1 finding(s) - CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0
```

**Sonra (test ortamı kurulu): 5 bulgu**

```
[CRITICAL] EC2-001 sg-0c44f715751e0c63f (audit-test-open-admin-ports)
    Port 22 is open to the internet (0.0.0.0/0 or ::/0).
[CRITICAL] EC2-002 sg-0c44f715751e0c63f (audit-test-open-admin-ports)
    Port 3389 is open to the internet (0.0.0.0/0 or ::/0).
[CRITICAL] S3-001 s3://audit-test-open-588034873535
    Block Public Access is not fully enabled. Off: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets
[HIGH] CT-001 account
    No CloudTrail trail is actively logging, so after an attack there would be no record of what the attacker did.
[HIGH] EBS-001 vol-00d6f0927270ed5f0
    The volume is not encrypted, so its data can be read if the disk or a snapshot of it is stolen.

5 finding(s) - CRITICAL: 3, HIGH: 2, MEDIUM: 0, LOW: 0
```

Beklenen 4 hata ve CloudTrail eksikliği, 8 kuralın hiçbirinde hata ya da yetki sorunu çıkmadan yakalandı.

**Canlı gösterilmeyen kurallar:** `IAM-001` (root'a access key oluşturmak güvenlik riski olduğu için), `IAM-002` (90 günlük anahtar 90 gün beklemeyi gerektirdiği için) ve `RDS-001` (paralı olduğu için) bu çalışmada canlı ortamda gösterilmedi. Üçü de `moto` ile yazılmış birim testleriyle doğrulandı (toplam 22 test).

### Ekran görüntüleri

AWS konsolundan alınan görüntüler, aracın yakaladığı hataların gerçekten hesapta var olduğunu gösterir.

**S3-001:** Bucket `audit-test-open-588034873535` üzerinde "Block all public access" kapalı ve dört ayarın hiçbiri işaretli değil.

![S3 Block Public Access kapalı](docs/screenshots/01-s3-block-public-access-off.jpg)

**EC2-001 ve EC2-002:** `audit-test-open-admin-ports` güvenlik grubunda 22 (SSH) ve 3389 (RDP) portları `0.0.0.0/0` kaynağına açık.

![Güvenlik grubu SSH ve RDP açık](docs/screenshots/02-security-group-ssh-rdp-open.jpg)

**EBS-001:** `vol-00d6f0927270ed5f0` diskinin şifreleme durumu "Not encrypted".

![EBS diski şifresiz](docs/screenshots/03-ebs-volume-not-encrypted.jpg)

**Bütçe uyarısı:** "My Zero-Spend Budget" tanımlı ve durumu "Healthy".

![Sıfır harcama bütçesi](docs/screenshots/04-budget-zero-spend-healthy.jpg)

[DOLDUR: aracın konsol çıktısının ekran görüntüsünü de buraya ekleyebilirsin. `python -m auditor --profile cloud-auditor` komutunu çalıştırıp görüntü al.]

## 8. Maliyet

- Hesapta sıfır harcama (0,01 $) bütçe uyarısı tanımlandı.
- Test kaynaklarından bucket ve güvenlik grubu ücretsizdir; 1 GB'lık disk için günlük maliyet bir cent'in çok altındadır. RDS maliyeti nedeniyle kurulmadı.
- Gerçekleşen maliyet: AWS'nin fatura sayfası yeni hesapta yüklenmediği için kesin tutar gösterilemedi. 18 Aralık 2026 itibarıyla sıfır harcama bütçesi "Healthy" durumundaydı, yani 0,01 $ eşiği aşılmamıştı (ekran görüntüsü Bölüm 7'de).

## 9. Güvenlik önlemleri ve sınırlılıklar

**Alınan önlemler**

- Root hesaba MFA eklendi; günlük işlerde root kullanılmadı.
- Tarama için ayrı, **salt okunur** kullanıcı (`cloud-auditor`) kullanıldı.
- Kurulum için ayrı ve **geçici** kullanıcı (`terraform-deployer`) açıldı; iş bitince silinir.
- Erişim anahtarları yalnızca yerel makinede tutuldu, depoya eklenmedi.
- Rapor çıktıları HTML'e yazılırken kaynak adları kaçışlanır.

**Sınırlılıklar**

- Yalnızca 8 kural vardır; CIS Benchmark'ın tamamını kapsamaz.
- Araç hata düzeltmez, yalnızca raporlar.
- `terraform-deployer` kullanıcısına dar bir politika yazıldı (`testenv/deployer-policy.json`), fakat AWS konsolundaki politika editörü girişi kabul etmediği için hazır `AmazonS3FullAccess` ve `AmazonEC2FullAccess` politikaları kullanıldı. Kullanıcı IAM yetkisine sahip değildir ve geçicidir.
- Gerçek hesapta yalnızca tek bir hesap ve temiz bir başlangıç durumu denendi.

## 10. Temizlik

Teslimden sonra maliyet doğmaması için:

- [ ] `terraform destroy` ile test kaynakları silindi.
- [ ] `terraform-deployer` kullanıcısı ve access key'i silindi.
- [ ] `cloud-auditor` access key'i silindi.

## 11. Yapay zekâ kullanım beyanı

Bu projede yapay zekâ aracı olarak **Claude (Anthropic)** kullanıldı.

- **Yapay zekâ ile yapıldı:** Proje iskeleti, kural motoru, raporlayıcılar ve birim testlerinin kod taslağı; Terraform test ortamı kodu; bu raporun ilk taslağı.
- **Öğrenci tarafından yapıldı:** Kuralların seçimi, risk seviyeleri ve gerekçeleri, kural başlıklarının ve çözüm cümlelerinin içeriği, AWS hesabı, MFA ve access key işlemleri, test ortamının kurulumuna onay, sonuçların değerlendirilmesi ve demo videosu.
- Yapay zekânın ürettiği kod öğrenci tarafından çalıştırıldı, sonuçları gerçek hesapta doğrulandı.
