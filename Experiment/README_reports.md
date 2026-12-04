# Báo cáo tái hiện Co²FuLL — RQ1 đến RQ4, và phần mở rộng RQ5–RQ6

| RQ | Báo cáo | Mức độ tái hiện | Kết luận chính |
|---|---|---|---|
| RQ1 — Ngữ cảnh hàm cho truy xuất | [RQ1/RQ1_report.md](RQ1/RQ1_report.md) | ✅ Đầy đủ ở giai đoạn đánh giá (dùng embedding và α do tác giả cung cấp) | Bảng II, ablation (Hình 10) và Recall@5 = 98,2% khớp bài báo, lệch ≤ 0,05 pp |
| RQ2 — Prompt và tham số LLM | [RQ2/RQ2_report.md](RQ2/RQ2_report.md) | ⚠️ Mẫu 50 query (250 cặp), 4 model cục bộ Q4 | Khớp các xu hướng định tính; giá trị F2 tuyệt đối thấp hơn ở model nhỏ; Coder‑14B và R1‑14B nhạy với temperature hơn mức bài báo mô tả |
| RQ3 — Giải thích của LLM | [RQ3/RQ3_report.md](RQ3/RQ3_report.md) | ⚠️ Định tính trên 13 giải thích; chưa làm Utility study | 10/10 giải thích đúng là hợp lý; 3/3 lỗi đã phân tích là semantic error (FP) |
| RQ4 — Co²FuLL trong bài toán BCSD | [RQ4/RQ4_report.md](RQ4/RQ4_report.md) | ⚠️ 50 query × 10.000 ứng viên; thiếu Asteria‑Pro; dùng lại dự đoán LLM của RQ2 | Coder‑14B đạt F2 85,3% (bài báo: 88,1%), cao hơn HermesSim+C 16,3% và giảm 42% số hàm cần kiểm tra; HermesSim gốc mạnh bất thường trên mẫu này |
| RQ5 — Stage 0 trên binary obfuscate | [RQ5/README.md](RQ5/README.md) | 🛠️ Dữ liệu đủ 5 biến thể; C `sub`/`all` dựng lại với bước gỡ substitution (2026-12-03), IDB/`.dg` đã tạo lại. Đã xong bước 1–3 cho mọi tập; script bước 6–8 đã có. Còn lại: pseudocode (bước 4), embedding HermesSim (bước 5), chạy bước 6–8 | — |
| RQ6 — Stage 0 (detect) có làm thay đổi kết quả trên binary clean không | [RQ6/README.md](RQ6/README.md) | ⚠️ Đã có phần detect và so sánh byte (D dựng lại 2026-12-02). Chưa chạy phần context bổ sung (2b) | Detect nhận nhầm 0/10 binary clean; ép chạy thì 10/10 binary D giống hệt B, nên embedding và pseudocode không đổi; phần context bổ sung chưa đo |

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

Stage 0 đã chạy xong: các tập A–D nằm trong [`Data_RQ5_RQ6/`](../Data_RQ5_RQ6/README.md). Việc còn lại là đưa dữ liệu
đó qua pipeline Co²FuLL cũ, không sửa gì, để đo lợi ích của stage 0. Lệnh chi tiết ở mục 5 của
[RQ5/README.md](RQ5/README.md).

| Bước | Việc | Code | Trạng thái |
|---|---|---|---|
| 0 | Symlink các tập vào `DBs/` | `stage_rq56.py` | ✅ |
| 1–2 | IDB và `.dg` | `Experiment/scripts/rq56_ida_steps.py` (gọi hàm của `cli_idbs.py`, `cli_DG.py`) | ✅ mọi tập (C `sub`/`all` tạo lại, `string_import` tạo mới ngày 2026-12-04) |
| 3 | Bổ sung context stage 0 cho C | `preprocessing/augment_dg.py` → `DBs/RQ56_C_<variant>_s0-DGs/` | ✅ 2026-12-04: `string_import` giữ 58/448 anchor; OLLVM 0 |
| 4 | Pseudocode | `IDA_scripts/IDA_code/cli_code.py` | ⏳ Thiếu nhiều: B 1/10, A `all` 2/10, C `sub`/`all` và `string_import` chưa có. `IDA_code.py` dừng khi decompile lỗi, cần wrapper bỏ qua hàm lỗi |
| 5 | Embedding HermesSim | Repo HermesSim → `DBs/RQ56-embedding/RQ56_<S>_hermessim.pkl` | Chưa có (HermesSim chưa cài) |
| 6 | Truy xuất Top-5 | `Experiment/scripts/rq56_retrieval.py` | Script xong; đã có `RQ5/data/queries.csv` (50 truy vấn) |
| 7 | LLM Few-Shot | `Experiment/scripts/rq56_llm.py` | Script xong; khoảng 230 giây/cặp trên CPU |
| 8 | Chỉ số | `Experiment/scripts/rq56_metrics.py` | Script xong |

RQ6: phần detect và so sánh byte đã có kết quả từ dữ liệu. Vì pipeline luôn bổ sung context, RQ6 còn phải bổ sung
context cho D trên IDB/`.dg` của B (làm được ngay) rồi chạy điều kiện `D_<variant>` bằng 3 script trên
([RQ6/README.md](RQ6/README.md), mục 3–4). Nếu D giữ 0 anchor thì phần 2b kết luận được ngay, không cần LLM.

**Việc còn lại, theo thứ tự:** (1) wrapper bỏ qua hàm decompile lỗi cho bước 4 và thêm `string_import` vào danh sách
hàm; (2) xuất pseudocode còn thiếu; (3) cài HermesSim, sinh embedding cho 11 tập; (4) chạy bước 6–8 cho `A_<v>`,
`C_<v>` (LLM tối đa 2.500 cặp, ≈ 230 giây/cặp); (5) RQ6 phần 2b; (6) viết báo cáo RQ5, RQ6.
