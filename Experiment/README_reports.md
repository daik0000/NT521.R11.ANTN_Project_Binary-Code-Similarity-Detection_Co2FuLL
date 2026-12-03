# Báo cáo tái hiện Co²FuLL — RQ1 đến RQ4, và phần mở rộng RQ5–RQ6

| RQ | Báo cáo | Mức độ tái hiện | Kết luận chính |
|---|---|---|---|
| RQ1 — Ngữ cảnh hàm cho truy xuất | [RQ1/RQ1_report.md](RQ1/RQ1_report.md) | ✅ Đầy đủ ở giai đoạn đánh giá (dùng embedding và α do tác giả cung cấp) | Bảng II, ablation (Hình 10) và Recall@5 = 98,2% khớp bài báo, lệch ≤ 0,05 pp |
| RQ2 — Prompt và tham số LLM | [RQ2/RQ2_report.md](RQ2/RQ2_report.md) | ⚠️ Mẫu 50 query (250 cặp), 4 model cục bộ Q4 | Khớp các xu hướng định tính; giá trị F2 tuyệt đối thấp hơn ở model nhỏ; Coder‑14B và R1‑14B nhạy với temperature hơn mức bài báo mô tả |
| RQ3 — Giải thích của LLM | [RQ3/RQ3_report.md](RQ3/RQ3_report.md) | ⚠️ Định tính trên 13 giải thích; chưa làm Utility study | 10/10 giải thích đúng là hợp lý; 3/3 lỗi đã phân tích là semantic error (FP) |
| RQ4 — Co²FuLL trong bài toán BCSD | [RQ4/RQ4_report.md](RQ4/RQ4_report.md) | ⚠️ 50 query × 10.000 ứng viên; thiếu Asteria‑Pro; dùng lại dự đoán LLM của RQ2 | Coder‑14B đạt F2 85,3% (bài báo: 88,1%), cao hơn HermesSim+C 16,3% và giảm 42% số hàm cần kiểm tra; HermesSim gốc mạnh bất thường trên mẫu này |
| RQ5 — Stage 0 trên binary obfuscate | [RQ5/README.md](RQ5/README.md) | 🛠️ Dữ liệu đủ 5 biến thể (`sub`, `bcf`, `fla`, `all`, `string_import`). C được dựng lại bằng pipeline mới (2026-12-01). Đã có IDB và `.dg` cho các tập OLLVM và B; chưa bổ sung context, chưa chạy embedding/LLM | — |
| RQ6 — Stage 0 (detect) có làm thay đổi kết quả trên binary clean không | [RQ6/README.md](RQ6/README.md) | ⚠️ Đã có phần detect và so sánh byte. D chưa được dựng lại bằng pipeline mới; chưa mở rộng detect ra dữ liệu cũ | Detect nhận nhầm 0/10 binary clean; ép chạy thì 10/10 binary D giống hệt B, nên kết quả Co²FuLL không đổi (khi không bổ sung context) |

**Phạm vi:** do giới hạn thời gian, RQ2–RQ4 được đánh giá trên mẫu 50 query (250 cặp Top‑5) trong `docs/rq2-preview-50queries/`. 13 cặp phân tích tay ở RQ3 đều thuộc mẫu này.

**Tính lại toàn bộ số liệu** (chỉ đọc kết quả có sẵn, không gọi LLM):

```bash
# RQ1–RQ3, khoảng 4 phút
~/miniconda3/envs/co2full-public/bin/python Experiment/scripts/compute_rq_metrics.py
# RQ4: lần đầu ~15 phút, các lần sau dùng bộ nhớ đệm độ tương đồng
~/miniconda3/envs/co2full-public/bin/python Experiment/scripts/rq4_table3.py
```

Các script ghi file CSV vào `Experiment/RQ{1,2,3,4}/data/`.

## Chạy thực nghiệm RQ5–RQ6

Dữ liệu nằm trong [`Data_RQ5_RQ6/`](../Data_RQ5_RQ6/README.md). Từ lần cập nhật ngày 2026-12-01, dữ liệu và
pipeline có ba thay đổi:

| Thay đổi | Ảnh hưởng tới thực nghiệm |
|---|---|
| Thêm biến thể **`string_import`** (Tigress: giấu import sau `dlsym`, mã hoá chuỗi), dựng bằng `Data_RQ5_RQ6/build_string_import.py` | RQ5 có 5 biến thể. Binary C giống hệt A, nên mọi khác biệt chỉ đến từ context stage 0 bổ sung |
| C (OLLVM) được dựng lại bằng pipeline mới: FLOSS tắt mặc định (cờ `--floss`), có `recovered_anchors.json` | Byte của binary C không đổi, nên IDB/`.dg` đã có vẫn dùng được. Context bổ sung lấy từ `recovered_anchors.json` |
| Bước bổ sung context đã có code: `preprocessing/augment_dg.py` (thay cho `inject_context.py`) | RQ5 bước 3 chạy được ngay. Thêm điều kiện ablation "C − bước 3" |

Thứ tự chạy (lệnh chi tiết trong từng README):

1. `python stage_rq56.py --sets A_string_import C_string_import`: symlink tập mới vào `DBs/`.
2. IDB và `.dg` cho `string_import`: `IDA_scripts/cli_idbs.py`, `IDA_scripts/IDA_DG/cli_DG.py`.
3. Bổ sung context cho C: `preprocessing/augment_dg.py` → `DBs/RQ56_C_<variant>_s0-DGs/`
   ([RQ5/README.md](RQ5/README.md), mục 3).
4. Hoàn tất pseudocode (bước 4a, hiện còn thiếu ở `A_all`, `B`, các tập C), embedding, truy xuất, LLM, chỉ số
   ([RQ5/README.md](RQ5/README.md), bước 4–8).
5. RQ6: chỉ khi có bổ sung context, dựng lại D bằng pipeline mới rồi bổ sung context cho D trên IDB/`.dg` của B
   ([RQ6/README.md](RQ6/README.md), mục 3).
