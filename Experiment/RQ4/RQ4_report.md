# Báo cáo RQ4 — Hiệu quả của Co²FuLL trong bài toán BCSD

> **RQ4.** Co²FuLL hiệu quả đến mức nào trong bài toán BCSD so với các baseline?

**Kết luận ngắn:**
- Trên mẫu 50 query đầu, **Co²FuLL với Qwen2.5‑Coder‑14B đạt F2 cao nhất: 85,3%** (bài báo: 88,1%).
- So với chỉ dùng truy xuất HermesSim+Context, Co²FuLL tăng F2 thêm **16,3%** (bài báo: 20,2%) và giảm số hàm cần người kiểm tra (Nv) từ 50 xuống 29, tức **−42%**.
- Các xu hướng sau **khớp với bài báo**:
  - LLM 14B vượt truy xuất đơn thuần; Qwen‑7B thì thấp hơn.
  - Qwen‑7B có Precision cao nhưng Recall thấp.
  - Model suy luận (R1) tốn thời gian nhất.
- **Điểm khác bài báo:** trên mẫu này, HermesSim gốc mạnh bất thường (F2 cao nhất 82,0%, so với 55,3% trong bài báo). Vì vậy khoảng cách giữa Co²FuLL và HermesSim nhỏ hơn nhiều so với bài báo. Nguyên nhân là thiên lệch chọn mẫu, phân tích ở mục 4.
- **Kiểm tra bổ sung (mục 5):** trên 50 query khác, chọn ngẫu nhiên và trải trên 16 project, context **có ích** cho HermesSim khi dùng Top‑K: F2@K tăng từ 46,7% lên 73,3% (bài báo: 55,3% lên 73,3%). Khi lọc theo ngưỡng T, hai phương pháp gần như ngang nhau (59,2% và 58,1%). Trên cùng mẫu này, Co²FuLL với Coder‑14B đạt **F2 88,0%** (bài báo: 88,1%), cao hơn HermesSim+Context 20,0% và giảm Nv từ 50 xuống 25. Riêng R1‑14B (69,2%) thấp hơn truy xuất đơn thuần, khác với bài báo.
- **Độ ổn định (mục 6):** qua ba mẫu 50 query, F2@K của HermesSim+Context dao động từ 73,3% đến 83,3%, còn HermesSim gốc từ 46,7% đến 80,0%. HermesSim+Context có F2@K cao nhất trong các baseline ở 2/3 mẫu.

---

## 1. Thiết lập

| Mục | Bài báo (Bảng III) | Nhóm |
|---|---|---|
| Tập đánh giá | D1‑XM: 1.000 query × 10.000 ứng viên (10 triệu cặp), 500 query có hàm đích | **50 query của mẫu RQ2** × 10.000 ứng viên = **500.000 cặp**, 25 query có hàm đích |
| Baseline | GMN, Trex, Asteria, Asteria‑Pro, HermesSim, HermesSim+Context | Như bài báo, **trừ Asteria‑Pro**: repo không có mã nguồn và embedding của nó |
| Quét tham số | Ngưỡng T ∈ [0, 1], Top‑K ∈ [1, 50]; báo cấu hình có F2 cao nhất | T từ 0 đến 1, bước 0,05; K từ 1 đến 50. Top‑K giữ cả các ứng viên hòa hạng (`rank(method="min")`), đúng ghi chú "Nv > 1.000 do hòa hạng" của bài báo |
| Co²FuLL | HermesSim+Context lấy Top‑5, rồi LLM Few-Shot (top_p 1.0, temperature 0) | Như bài báo, dùng 4 model cục bộ. Dự đoán lấy lại từ RQ2, **không chạy thêm LLM** |
| Độ đo | P = TP/Nv, R = TP/(số query có hàm đích), F2, Nv = TP + FP | Như bài báo. Phản hồi LLM sai định dạng được tính là "no" (không báo cho người kiểm tra) |

**Cách tính:**
- Độ tương đồng được tính bằng đúng code của repo: `utils/model_sim_rank.py` và `core/context.py`, cùng embedding và DG đã dùng ở RQ1, với α = 0,6 cho HermesSim.
- Script: `Experiment/scripts/rq4_table3.py`. Lần chạy đầu mất ~15 phút; độ tương đồng được lưu đệm tại [data/rq4_sims_50queries.pkl.gz](data/rq4_sims_50queries.pkl.gz), nên các lần chạy sau chỉ mất vài giây.

**Kiểm tra chéo (đều đạt):** [data/rq4_sanity_checks.csv](data/rq4_sanity_checks.csv)
- Thứ hạng của 25 cặp dương tính trên 50 query trùng với thứ hạng trong kết quả RQ1 (tính trên 1.000 query), ở cả 5 phương pháp.
- Top‑5 của HermesSim+Context trùng đúng **250/250 cặp** D2 mà RQ2 đã đưa cho LLM. Nhờ vậy, kết quả LLM của RQ2 dùng được trực tiếp cho RQ4.

---

## 2. Bảng III — kết quả của nhóm so với bài báo

Mỗi ô ghi **Nhóm / Bài báo**. Nv của nhóm tính trên 50 query; Nv của bài báo tính trên 1.000 query.

### Baseline

| Phương pháp | T | P@T | R@T | **F2@T** | Nv@T | K | P@K | R@K | **F2@K** | Nv@K |
|---|---|---|---|---|---|---|---|---|---|---|
| GMN | 1,00 / 0,95 | 100 / 0,2 | 4,0 / 67,0 | **5,0 / 0,8** | 1 / 196.075 | 1 / 1 | 6,0 / 8,9 | 12,0 / 17,8 | **10,0 / 14,8** | 50 / 1.003 |
| Trex | 0,95 / 0,95 | 18,2 / 14,1 | 8,0 / 9,2 | **9,0 / 9,9** | 11 / 326 | 1 / 1 | 10,0 / 10,6 | 20,0 / 21,2 | **16,7 / 17,7** | 50 / 1.002 |
| Asteria | 0,95 / 0,95 | 36,7 / 26,1 | 44,0 / 37,8 | **42,3 / 34,7** | 30 / 725 | 1 / 1 | 32,0 / 24,9 | 64,0 / 50,4 | **53,3 / 41,8** | 50 / 1.011 |
| Asteria‑Pro | – / 0,95 | – / 0,7 | – / 48,0 | **– / 0,8** | – / 33.278 | – / 1 | – / 30,5 | – / 60,0 | **– / 50,3** | – / 984 |
| HermesSim | 0,65 / 0,70 | 75,0 / 26,3 | 84,0 / 67,4 | **82,0 / 51,4** | 28 / 1.279 | 1 / 1 | 46,0 / 33,2 | 92,0 / 66,4 | **76,7 / 55,3** | 50 / 1.000 |
| HermesSim+Context | 0,70 / 0,80 | 72,7 / 48,4 | 64,0 / 61,0 | **65,6 / 58,0** | 22 / 630 | 1 / 1 | 44,0 / 44,0 | 88,0 / 88,0 | **73,3 / 73,3** | 50 / 1.000 |

### Co²FuLL (HermesSim+Context, Top‑5, rồi LLM Few-Shot)

| LLM (nhóm / bài báo) | P@5 | R@5 | **F2@5** | Nv | Thời gian LLM thêm (giờ) |
|---|---|---|---|---|---|
| Qwen2.5‑7B | 100 / 91,4 | 48,0 / 67,8 | **53,6 / 71,5** | 12 / 371 | 1,8 / 3,3 |
| Qwen2.5‑Coder‑14B | 75,9 / 86,7 | 88,0 / 88,4 | **85,3 / 88,1** | 29 / 510 | 3,3 / 4,7 |
| Qwen2.5‑14B | 66,7 / 83,0 | 88,0 / 89,8 | **82,7 / 88,4** | 33 / 541 | 3,5 / 4,8 |
| DeepSeek‑R1‑14B (distill) / DeepSeek‑R1 | 65,6 / 50,6 | 84,0 / 96,2 | **79,6 / 81,5** | 32 / 951 | 15,3 / 48,8 |
| Qwen‑72B / GPT‑4o / DeepSeek‑V3 | – | – | **– / 90,3 · 88,7 · 91,2** | – | – |

Ghi chú về các cột:
- **Thời gian LLM thêm:** của nhóm là tổng thời gian gọi model trên 250 cặp, chạy CPU cục bộ. Của bài báo là thời gian gọi API trên ~5.000 cặp. Hai con số không so sánh trực tiếp được.
- **Chi phí tiền:** nhóm không có (chạy cục bộ).
- **Thời gian FG/Matching của baseline:** nhóm không đo.

Dữ liệu: [data/rq4_table3.csv](data/rq4_table3.csv). Toàn bộ đường quét T/K: [data/rq4_baseline_sweep.csv](data/rq4_baseline_sweep.csv).

---

## 3. Đối chiếu các nhận định của bài báo

| Nhận định của bài báo | Kết quả của nhóm | Đánh giá |
|---|---|---|
| Baseline yếu cho F2 thấp ngay cả khi chọn T/K tốt nhất (GMN, Trex < 18%) | GMN 10,0%, Trex 16,7% | Khớp |
| Top‑K tốt hơn lọc theo ngưỡng, vì ngưỡng cần Nv rất lớn mới đạt recall cao | Đúng với GMN, Trex, Asteria và HermesSim+C. Riêng HermesSim gốc: lọc theo ngưỡng (82,0) tốt hơn Top‑K (76,7) | Khớp phần lớn |
| HermesSim+Context đạt F2 73,3%, cao hơn HermesSim 32,5% | Đúng 73,3%, nhưng **thấp hơn** HermesSim gốc (F2@T 82,0; F2@K 76,7) | Không khớp trên mẫu này (mục 4); khớp với Top‑K trên mẫu phân tầng (mục 5) |
| Co²FuLL với LLM mạnh vượt mọi baseline | Coder‑14B 85,3 và Qwen‑14B 82,7 đều ≥ baseline tốt nhất (HermesSim 82,0) | Khớp, nhưng cách biệt nhỏ |
| LLM giúp tăng F2 so với HermesSim+Context đơn thuần | Coder‑14B +16,3%, Qwen‑14B +12,8%, R1‑14B +8,5% (bài báo: +20,2%, +20,6%, +11,2%) | Khớp |
| Qwen‑7B làm F2 giảm so với HermesSim+C (71,5 < 73,3): Precision cao, Recall thấp | 53,6 < 73,3, với P 100% và R 48% | Khớp, mức giảm lớn hơn |
| R1 có Recall cao nhất nhưng Precision thấp nhất và Nv lớn nhất | R1‑14B: Precision thấp nhất (65,6), nhưng Recall không cao nhất (84 so với 88) | Khớp một phần |
| LLM giảm Nv (DeepSeek‑V3: 1.000 → 586, −41,4%) | Coder‑14B: 50 → 29 (−42%); Qwen‑14B: −34%; R1‑14B: −36% | Khớp |
| Chi phí thêm nhỏ vì LLM chỉ xét Top‑5; R1 tốn nhất | Thời gian LLM tỉ lệ với số query (5 cặp mỗi query); R1‑14B tốn gấp ~4–9 lần các model khác | Khớp |

---

## 4. Vì sao HermesSim gốc mạnh bất thường trên mẫu này

| Chỉ số (XM) | 500 query có hàm đích (RQ1) | 25 query có hàm đích của mẫu |
|---|---|---|
| HermesSim R@1 | 66,4% | **92,0%** |
| HermesSim+Context R@1 | 88,0% | 88,0% |

1. **Mẫu chỉ gồm 2 project** (a2ps và binutils), được lấy theo thứ tự file chứ không lấy ngẫu nhiên. Với các hàm của hai project này, embedding HermesSim gốc đã phân biệt rất tốt, nên ngữ cảnh không còn nhiều chỗ để cải thiện. Trên toàn bộ D1, ngữ cảnh tăng R@1 từ 66,4% lên 88,0%; trên mẫu này lại giảm nhẹ từ 92% xuống 88%.
2. **Mẫu chỉ chứa query mà hàm đích nằm trong Top‑5 của HermesSim+Context.** Trên D1 có ~1,8% query bị Top‑5 bỏ sót hàm đích, và những query này không có trong mẫu. Vì vậy, Recall tối đa của Co²FuLL trên mẫu là 100%, so với 98,2% trên D1.
3. **T và K được chọn trên chính 50 query đánh giá.** Bài báo cũng chọn trên tập test, nhưng với chỉ 25 cặp dương, cấu hình "tốt nhất" dễ bị quá khớp. Ví dụ, F2 của HermesSim giảm từ 82,0 xuống 73,9 khi đổi T từ 0,65 sang 0,60, và xuống 75,0 khi đổi sang 0,70.

Vì vậy, kết quả RQ4 của nhóm nên được trình bày là **khớp xu hướng của phần LLM**: LLM tăng F2 và giảm Nv so với truy xuất đơn thuần. Phần so sánh baseline trên mẫu này thì chưa đại diện được cho D1, nên nhóm đánh giá lại các baseline trên một mẫu khác ở mục 5.

---

## 5. Đánh giá lại trên mẫu phân tầng theo project (baseline và LLM)

**Cách chọn mẫu:** 50 query của D1‑XM, gồm 25 query có hàm đích và 25 query không có. Số query của mỗi project tỉ lệ với D1, chọn ngẫu nhiên trong từng project với seed cố định (2026). Việc chọn không dùng kết quả của bất kỳ phương pháp nào. Mẫu trải trên 16 project, so với 2 project của mẫu cũ. Mỗi query vẫn được so với toàn bộ ứng viên của nó (500.000 cặp).

Mỗi ô ghi **Nhóm / Bài báo**. Nv của nhóm tính trên 50 query; Nv của bài báo tính trên 1.000 query.

### Baseline

| Phương pháp | T | P@T | R@T | **F2@T** | Nv@T | K | P@K | R@K | **F2@K** | Nv@K |
|---|---|---|---|---|---|---|---|---|---|---|
| GMN | 0,95 / 0,95 | 0,3 / 0,2 | 76,0 / 67,0 | **1,2 / 0,8** | 7.509 / 196.075 | 1 / 1 | 14,0 / 8,9 | 28,0 / 17,8 | **23,3 / 14,8** | 50 / 1.003 |
| Trex | 0,90 / 0,95 | 6,5 / 14,1 | 24,0 / 9,2 | **15,5 / 9,9** | 93 / 326 | 2 / 1 | 7,0 / 10,6 | 28,0 / 21,2 | **17,5 / 17,7** | 100 / 1.002 |
| Asteria | 0,95 / 0,95 | 25,8 / 26,1 | 32,0 / 37,8 | **30,5 / 34,7** | 31 / 725 | 1 / 1 | 15,7 / 24,9 | 32,0 / 50,4 | **26,5 / 41,8** | 51 / 1.011 |
| HermesSim | 0,70 / 0,70 | 34,6 / 26,3 | 72,0 / 67,4 | **59,2 / 51,4** | 52 / 1.279 | 1 / 1 | 28,0 / 33,2 | 56,0 / 66,4 | **46,7 / 55,3** | 50 / 1.000 |
| HermesSim+Context | 0,70 / 0,80 | 27,8 / 48,4 | 80,0 / 61,0 | **58,1 / 58,0** | 72 / 630 | 1 / 1 | 44,0 / 44,0 | 88,0 / 88,0 | **73,3 / 73,3** | 50 / 1.000 |

**Nhận xét:**
- **Với Top‑K, context giúp rõ rệt:** F2@K tăng từ 46,7 lên 73,3. R@1 tăng từ 56% lên 88%, tức thêm 8 trong 25 hàm đích được xếp hạng 1, với cùng Nv = 50.
- **Với ngưỡng T, context không cải thiện F2:** 58,1 so với 59,2. Recall tăng (72 lên 80) nhưng Precision giảm (34,6 xuống 27,8). Bài báo ghi nhận mức tăng nhỏ (51,4 lên 58,0).
- **Nếu mỗi phương pháp dùng cấu hình tốt nhất của nó**, HermesSim+Context đạt 73,3 (Top‑1), cao hơn HermesSim 59,2 (T = 0,70).

**Mẫu này có điển hình không?** Nhóm lặp lại đúng cách chọn mẫu trên với 10.000 seed và tính R@1 từ thứ hạng có sẵn của RQ1:

| R@1 (%) | 500 query có đích của D1 | Mẫu này | Trung bình 10.000 mẫu | Khoảng 95% |
|---|---|---|---|---|
| HermesSim | 66,4 | 56,0 | 65,6 | 48,0 – 80,0 |
| HermesSim+Context | 88,0 | 88,0 | 87,7 | 76,0 – 100,0 |
| Mức tăng nhờ context (điểm %) | 21,6 | 32,0 | 22,1 | 8,0 – 40,0 |

- Context làm tăng R@1 ở 99,5% số mẫu, nên hướng của kết luận không phụ thuộc vào seed.
- Mức tăng 32 điểm của mẫu này **cao hơn** mức thật trên D1 (21,6 điểm), vì HermesSim ở mẫu này hơi thấp hơn trung bình. Khi nói về độ lớn của lợi ích, nên dùng số trên D1.

### Co²FuLL (HermesSim+Context, Top‑5, rồi LLM Few-Shot) trên mẫu phân tầng

Cấu hình như mục 2: Few-Shot, top_p 1.0, temperature 0, 250 cặp cho mỗi model. 20 cặp trùng với mẫu đầu được dùng lại kết quả cũ.

| LLM (nhóm / bài báo) | P@5 | R@5 | **F2@5** | Nv | F2 so với HermesSim+Context (73,3) | Thời gian LLM thêm (giờ) |
|---|---|---|---|---|---|---|
| Qwen2.5‑7B | 100 / 91,4 | 56,0 / 67,8 | **61,4 / 71,5** | 14 / 371 | −16,3% / −2,5% | 2,3 / 3,3 |
| Qwen2.5‑Coder‑14B | 88,0 / 86,7 | 88,0 / 88,4 | **88,0 / 88,1** | 25 / 510 | +20,0% / +20,2% | 4,8 / 4,7 |
| Qwen2.5‑14B | 84,0 / 83,0 | 84,0 / 89,8 | **84,0 / 88,4** | 25 / 541 | +14,5% / +20,6% | 5,2 / 4,8 |
| DeepSeek‑R1‑14B (distill) / DeepSeek‑R1 | 60,0 / 50,6 | 72,0 / 96,2 | **69,2 / 81,5** | 30 / 951 | −5,6% / +11,2% | 21,4 / 48,8 |

Thời gian là tổng thời gian gọi model của 2 luồng song song, nên thời gian chờ thực tế chỉ khoảng một nửa.

**Nhận xét:**
- **Coder‑14B tốt nhất và rất sát bài báo:** F2 88,0% (bài báo: 88,1%), cao hơn HermesSim+Context 20,0%. Nv giảm từ 50 xuống 25 (−50%) trong khi Recall giữ nguyên 88%.
- **So với HermesSim gốc:** F2 của Coder‑14B là 88,0, còn cấu hình tốt nhất của HermesSim đạt 59,2. Khoảng cách lớn này gần với bài báo (88,1 so với 55,3) và không xuất hiện ở mẫu đầu (85,3 so với 82,0).
- **Qwen‑7B vẫn thấp hơn truy xuất đơn thuần:** Precision 100% nhưng Recall chỉ 56%, cùng xu hướng với bài báo.
- **R1 không khớp bài báo:** F2 69,2, thấp hơn HermesSim+Context (73,3), trong khi bài báo ghi nhận tăng 11,2%. R1 bỏ sót 6 hàm đích có trong Top‑5 và báo nhầm 12 hàm. Nhóm dùng bản distill 14B, không phải DeepSeek‑R1 đầy đủ, nên kết quả này không bác bỏ kết quả của bài báo.
- **Recall tối đa là 96%:** Top‑5 của HermesSim+Context chứa 24/25 hàm đích, nên LLM không thể tìm ra hàm còn lại.

**So sánh F2@5 của LLM giữa hai mẫu:**

| | 50 query đầu (mục 2) | 50 query phân tầng | Bài báo |
|---|---|---|---|
| HermesSim+Context (không LLM) | 73,3 | 73,3 | 73,3 |
| Qwen2.5‑7B | 53,6 | 61,4 | 71,5 |
| Qwen2.5‑Coder‑14B | 85,3 | 88,0 | 88,1 |
| Qwen2.5‑14B | 82,7 | 84,0 | 88,4 |
| DeepSeek‑R1‑14B (distill) | 79,6 | 69,2 | 81,5 (R1 đầy đủ) |

Thứ tự Coder‑14B > Qwen‑14B > R1‑14B > Qwen‑7B giữ nguyên ở cả hai mẫu. Riêng kết luận "R1 tốt hơn truy xuất đơn thuần" đổi chiều giữa hai mẫu, nên chưa chắc chắn.

**Giới hạn:** mẫu chỉ có 25 query có đích, nên mỗi hàm đích tìm đúng hay sai làm Recall thay đổi 4 điểm. Các chênh lệch nhỏ, như Coder‑14B (88,0) và Qwen‑14B (84,0), chỉ tương ứng với 1 hàm đích và 1 báo nhầm.

Script: `Experiment/scripts/rq4_stratified.py` (baseline), `Experiment/scripts/rq4_stratified_llm.py` (LLM). Dữ liệu: [bảng đầy đủ baseline và LLM](data/rq4_stratified_table3_full.csv), [250 cặp Top‑5](data/rq4_stratified_top5.csv), [danh sách query](data/rq4_stratified_queries.csv), [bảng kết quả](data/rq4_stratified_table3.csv), [đường quét T/K](data/rq4_stratified_sweep.csv), [lặp mẫu](data/rq4_stratified_r1_resampling.csv), [kiểm tra chéo với RQ1](data/rq4_stratified_sanity_checks.csv) (cả 5 phương pháp đều khớp).

---

## 6. Độ ổn định: đánh giá thêm trên 50 query cuối của D1

**Cách chọn mẫu:** mẫu cũ là 25 query có hàm đích và 25 query không có, đứng **đầu** hai danh sách xếp theo tên. Mẫu này lấy 25 + 25 query đứng **cuối** hai danh sách đó, không thêm điều kiện nào. Các query có đích thuộc sharutils (16), recutils (5) và wdiff (4). Các query không có đích thuộc lightning (10), recutils (10), osip (2), sharutils (2) và readline (1). Mẫu không trùng query nào với mẫu đầu, và trùng 4 query với mẫu phân tầng.

Mỗi ô ghi **Nhóm / Bài báo**, cách tính như mục 5.

| Phương pháp | T | P@T | R@T | **F2@T** | Nv@T | K | P@K | R@K | **F2@K** | Nv@K |
|---|---|---|---|---|---|---|---|---|---|---|
| GMN | 0,95 / 0,95 | 0,2 / 0,2 | 52,0 / 67,0 | **0,8 / 0,8** | 8.279 / 196.075 | 13 / 1 | 1,9 / 8,9 | 48,0 / 17,8 | **8,0 / 14,8** | 650 / 1.003 |
| Trex | 0,85 / 0,95 | 1,1 / 14,1 | 24,0 / 9,2 | **4,8 / 9,9** | 528 / 326 | 1 / 1 | 12,0 / 10,6 | 24,0 / 21,2 | **20,0 / 17,7** | 50 / 1.002 |
| Asteria | 0,95 / 0,95 | 50,0 / 26,1 | 52,0 / 37,8 | **51,6 / 34,7** | 26 / 725 | 1 / 1 | 30,0 / 24,9 | 60,0 / 50,4 | **50,0 / 41,8** | 50 / 1.011 |
| HermesSim | 0,80 / 0,70 | 22,4 / 26,3 | 60,0 / 67,4 | **44,9 / 51,4** | 67 / 1.279 | 1 / 1 | 48,0 / 33,2 | 96,0 / 66,4 | **80,0 / 55,3** | 50 / 1.000 |
| HermesSim+Context | 0,80 / 0,80 | 45,9 / 48,4 | 68,0 / 61,0 | **62,0 / 58,0** | 37 / 630 | 1 / 1 | 50,0 / 44,0 | 100,0 / 88,0 | **83,3 / 73,3** | 50 / 1.000 |

**So sánh ba mẫu** (mỗi ô: F2@T / F2@K, %):

| Phương pháp | 50 query đầu (mục 2) | 50 query phân tầng (mục 5) | 50 query cuối | Biên độ F2@T | Biên độ F2@K |
|---|---|---|---|---|---|
| GMN | 5,0 / 10,0 | 1,2 / 23,3 | 0,8 / 8,0 | 4,2 | 15,3 |
| Trex | 9,0 / 16,7 | 15,5 / 17,5 | 4,8 / 20,0 | 10,7 | 3,3 |
| Asteria | 42,3 / 53,3 | 30,5 / 26,5 | 51,6 / 50,0 | 21,1 | 26,8 |
| HermesSim | 82,0 / 76,7 | 59,2 / 46,7 | 44,9 / 80,0 | 37,1 | 33,3 |
| **HermesSim+Context** | 65,6 / 73,3 | 58,1 / 73,3 | 62,0 / 83,3 | **7,5** | **10,0** |

Biên độ là hiệu giữa giá trị cao nhất và thấp nhất trong ba mẫu.

**Nhận xét:**
- **HermesSim+Context ổn định hơn rõ so với HermesSim và Asteria**, hai baseline có F2 đáng kể còn lại. GMN và Trex có biên độ nhỏ hơn ở một số cột, nhưng vì F2 của chúng luôn thấp.
- **Context không thắng HermesSim ở mọi mẫu.** Với F2@K, context thua ở mẫu đầu (73,3 so với 76,7) và thắng ở hai mẫu còn lại. Với F2@T, context thua ở mẫu đầu (65,6 so với 82,0), gần ngang ở mẫu phân tầng và thắng ở mẫu cuối (62,0 so với 44,9).
- **Ở mẫu cuối, lợi ích với Top‑K rất nhỏ:** HermesSim xếp đúng hạng 1 cho 24/25 hàm đích, thêm context thành 25/25. Mức tăng 3,3 điểm F2 chỉ đến từ **một** query. F2@K 83,3% cũng là mức tối đa có thể đạt với K = 1, vì một nửa số query không có hàm đích.
- **Ở mẫu cuối, lợi ích rõ hơn nằm ở ngưỡng T:** Precision tăng từ 22,4 lên 45,9 và Nv giảm từ 67 xuống 37.

**Giới hạn:** ba mẫu là quá ít để kết luận thống kê về độ ổn định. Mẫu cuối cũng lệch về ít project như mẫu đầu, nên mẫu phân tầng ở mục 5 vẫn đại diện cho D1 tốt hơn. Mẫu này chưa có kết quả LLM.

Script: `Experiment/scripts/rq4_stratified.py --sample tail`. Dữ liệu: [danh sách query](data/rq4_tail_queries.csv), [bảng kết quả](data/rq4_tail_table3.csv), [đường quét T/K](data/rq4_tail_sweep.csv), [kiểm tra chéo với RQ1](data/rq4_tail_sanity_checks.csv) (cả 5 phương pháp đều khớp).

---

## 7. Các điểm kỹ thuật cần ghi nhận

- **Asteria thiếu embedding cho 1 query trong mẫu** (`binutils-2.30_clang-4.0_arm_32_O2_objdump.elf.strip@0x7267c`); trên 500 query có hàm đích của D1, có 2 query bị thiếu. Với query này, mọi ứng viên có cùng độ tương đồng nên đều hòa ở hạng 1. Lần chạy đầu tính cả 10.000 cặp đó vào Nv@K, khiến F2@K của Asteria chỉ còn ~1%. Nhóm coi trường hợp này là "phương pháp không trả về ứng viên" (P/R/F2 đã tính lại như trong bảng). Trong RQ1, query này có hạng trung bình 5.000,5, đúng như dự kiến. Đây cũng là hàm rất dài xuất hiện trong 2 cặp LLM phân loại sai ở RQ3.
- **GMN:** độ tương đồng tập trung sát 1,0, nên bước ngưỡng 0,05 quá thô (T tốt nhất là 1,00, Nv = 1). Bài báo cũng ghi nhận GMN có F2@T rất thấp (0,8%).
- **Asteria‑Pro:** không tái hiện được. Bảng trên giữ nguyên số của bài báo để tham khảo.

## 8. Kết luận

Trong phạm vi 50 query đầu, nhóm tái hiện được câu trả lời RQ4 của bài báo ở **phần đóng góp của LLM**: Co²FuLL với LLM 14B (Coder‑14B, Qwen‑14B) đạt F2 cao nhất và giảm khoảng 35–42% số hàm cần kiểm tra thủ công. Giá trị F2 của Coder‑14B (85,3%) và R1 (79,6%) cũng gần với bài báo (88,1% và 81,5%). Ngược lại, khoảng cách lớn giữa Co²FuLL và HermesSim gốc như trong bài báo **không xuất hiện** trên mẫu này. Lý do là các query của a2ps và binutils vốn dễ với HermesSim, nên ngữ cảnh không còn tạo ra khác biệt như trên toàn bộ D1.

Khi đánh giá lại các baseline trên 50 query phân tầng theo 16 project (mục 5), lợi ích của context xuất hiện trở lại với Top‑K: F2@K tăng từ 46,7% lên 73,3%, cùng xu hướng với bài báo. Với ngưỡng T, context không cải thiện F2. Trên cùng mẫu, Co²FuLL với Coder‑14B đạt F2 88,0%, gần bằng bài báo (88,1%) và cao hơn hẳn HermesSim gốc (59,2%). Như vậy, trên mẫu đại diện hơn cho D1, nhóm tái hiện được cả hai phần của câu trả lời RQ4: context cải thiện truy xuất Top‑K, và LLM 14B cải thiện tiếp F2 đồng thời giảm một nửa số hàm cần kiểm tra. Hai điểm chưa khớp là Qwen‑7B giảm F2 nhiều hơn bài báo, và R1‑14B (bản distill) không cải thiện F2.

Qua ba mẫu 50 query (mục 6), HermesSim+Context cho F2 ổn định hơn HermesSim và Asteria: F2@K luôn từ 73,3% trở lên, trong khi HermesSim gốc có mẫu chỉ đạt 46,7%. Tuy vậy, context không thắng HermesSim ở mọi mẫu; lợi ích rõ nhất khi HermesSim gốc gặp khó.
