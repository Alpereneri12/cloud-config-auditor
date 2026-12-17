# Test ortamı (kasıtlı açık kaynaklar)

Araç bu ortamı tarayıp açıkları yakalamalıdır. **Hiçbir gerçek veri yoktur:** bucket boş, güvenlik grubu hiçbir makineye bağlı değil, disk boş.

| Kaynak | Yakalanması beklenen kural |
|---|---|
| S3 bucket, Block Public Access kapalı | S3-001 |
| Güvenlik grubu, 22 herkese açık | EC2-001 |
| Güvenlik grubu, 3389 herkese açık | EC2-002 |
| Şifresiz 1 GB EBS diski | EBS-001 |
| (kaynak yok, yeni hesapta trail yoktur) | CT-001 |

IAM-001, IAM-002 ve RDS-001 canlı ortamda gösterilmez (riskli, 90 gün gerektirir veya paralı); birim testleriyle doğrulanır.

## Kullanım

```bash
cd testenv
terraform init
terraform plan      # ne kurulacağını gösterir, hiçbir şey kurmaz
terraform apply     # kurar
cd ..
python -m auditor --profile cloud-auditor
cd testenv
terraform destroy   # her şeyi siler
```

Kurulumu `terraform-deployer` adlı geçici bir IAM kullanıcısı yapar (`AmazonS3FullAccess` + `AmazonEC2FullAccess`, IAM yetkisi yok). Tarama ise salt okunur `cloud-auditor` kullanıcısıyla yapılır. İş bittiğinde `terraform destroy` çalıştırılır ve deployer kullanıcısı silinir.

`deployer-policy.json`, aynı işi yapan daha dar bir yetki taslağıdır. AWS konsolunda politika editörü girişi kabul etmediği için bu çalışmada kullanılmadı.
