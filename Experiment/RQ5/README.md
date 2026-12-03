# RQ5 — Pipeline mới xử lý binary bị obfuscate tốt đến đâu?

> **RQ5.** Khi thêm stage 0 (deobfuscate) vào trước Co²FuLL, khả năng tìm đúng hàm của Co²FuLL
> trên binary bị obfuscate thay đổi thế nào so với khi không có stage 0?

| | Tập | Nội dung |
|---|---|---|
| **Base** | A | Binary obfuscate → Co²FuLL |
| **So sánh** | C | Tập A → stage 0 (`--force`) → Co²FuLL, có bổ sung context từ stage 0 (bước 3) |
| *(ablation)* | C − bước 3 | Như C nhưng dùng `.dg` gốc của IDA, không bổ sung context |

**Kỳ vọng:**
* `fla`, `bcf`, `all`: C tốt hơn A rõ rệt. Stage 0 làm sạch chính binary (gỡ flatten, patch opaque predicate).
* `string_import`: C tốt hơn A **chỉ nhờ context**. Binary C giống hệt A, nhưng import bị giấu và chuỗi
  bị mã hoá được khôi phục rồi đưa vào `.dg`.
* `sub`: C tốt hơn A, nhờ bước gỡ instruction substitution (`preprocessing/sub_simplify.py`, 2026-12-03), **sau khi
  C/sub được dựng lại** với bước này (bản C/sub hiện tại, dựng ngày 2026-12-01, vẫn giống hệt A). Trên `nm`, độ giống
  pseudocode IDA với bản clean tăng từ 0,940 lên 0,981 (xem `preprocessing/README.md`).

**Trạng thái** (cập nhật 2026-12-02):

| Bước | A (`sub/bcf/fla/all`) | C (`sub/bcf/fla/all`) | B | A, C `string_import` |
|---|---|---|---|---|
| 0. Dữ liệu + stage 0 | ✅ | ✅ dựng lại bằng pipeline mới (2026-12-01) | ✅ | ✅ (2026-12-01) |
| 1. IDB | ✅ | ✅ (vẫn dùng được, xem dưới bảng) | ✅ | ❌ |
| 2. `.dg` | ✅ | ✅ | ✅ | ❌ |
| 3. Bổ sung context (`augment_dg.py`) | — | ❌ | — | ❌ (chỉ C) |
| 4a. Pseudocode | ⚠️ còn thiếu một phần | ⚠️ còn thiếu một phần | ⚠️ còn thiếu một phần | ❌ |
| 4b–8 | ❌ | ❌ | ❌ | ❌ |

* Lần dựng lại C ngày 2026-12-01 (commit `e2190e6`) **không đổi byte nào** của 40 file `.elf.strip`
  OLLVM trong C: commit đó không có file binary nào của C OLLVM. Chỉ các file trong
  `C/<variant>/stage0/<bin>/` thay đổi.
  Vì vậy IDB và `.dg` tạo ngày 2026-11-29 (`IDBs/RQ56_C_*`, `DBs/RQ56_C_*-DGs`) vẫn dùng được; bước 3 dùng
  `recovered_anchors.json` mới.
* **Bước 4a chưa xong.** Số binary đã có pseudocode trong `DBs/RQ56_<S>-top_k_code/`:
  * đủ 10: `A_sub`, `A_bcf`, `A_fla`;
  * còn thiếu: `C_sub` 9, `C_fla` 7, `C_bcf` 6, `C_all` 3, `A_all` 2, `B` 1.
  * `Experiment/RQ5/data/step4a_ida_code.log` có 10 lỗi IDA, ví dụ `interr_exc_t` trên `objcopy` bản `all`.

---

## 1. Dữ liệu đầu vào

Tất cả nằm trong [`Data_RQ5_RQ6/`](../../Data_RQ5_RQ6/README.md). Cách dựng xem trong README của thư mục đó.

| Đường dẫn | Vai trò trong RQ5 |
|---|---|
| `Data_RQ5_RQ6/A/{sub,bcf,fla,all,string_import}/*.elf.strip` | Phía **truy vấn**, điều kiện base |
| `Data_RQ5_RQ6/C/{sub,bcf,fla,all,string_import}/*.elf.strip` | Phía **truy vấn**, điều kiện so sánh. **Cùng tên file, cùng địa chỉ hàm** với A |
| `Data_RQ5_RQ6/C/<variant>/stage0/<bin>/recovered_anchors.json` | Import và chuỗi stage 0 khôi phục được, kèm nơi dùng. Đây là đầu vào của bước 3 |
| `Data_RQ5_RQ6/C/<variant>/stage0/<bin>/stage0_report.json` | Kết quả detect, khôi phục, gỡ CFF/BCF, dùng để chẩn đoán |
| `Data_RQ5_RQ6/B/*.elf.strip` | **Tập ứng viên** (pool) cho mọi điều kiện: bản clean cùng chương trình |
| `Data_RQ5_RQ6/ground_truth/<variant>/<bin>.json` | `{"0x<addr>": {"name", "size"}}` lấy từ binary chưa strip → nhãn |
| `Data_RQ5_RQ6/summary.csv`, `summary_string_import.csv` | Một dòng cho mỗi binary C/D: detect, số chuỗi/import khôi phục, số hàm flatten, số lệnh opaque đã patch, thời gian |

**Nguồn binary:** 10 chương trình (a2ps: `a2ps`, `fixnt`; binutils-2.30: `addr2line`, `ar`, `as`, `c++filt`,
`elfedit`, `gprof`, `nm`, `objcopy`), x86-64, `-O0`.

| Biến thể | Công cụ obfuscate | Compiler | Tên file |
|---|---|---|---|
| `sub`, `bcf`, `fla`, `all` | Obfuscator-LLVM 4.0.1. Binary build sẵn của BinKit | O-LLVM 4.0.1 | `*_clang-obfus-{sub,bcf,fla,all}_*` |
| `string_import` | Tigress: giấu import sau `dlopen`/`dlsym`, mã hoá chuỗi (`EncodeStrings`). Nhóm tự build, nguồn ở `Data_advance/string_import/combined/` | clang 23.1.5 | `*_clang-obfus-strimp_*` |
| clean (B) | Không. Binary BinKit | clang 4.0.0 | `*_clang-4.0_*` |

Stage 0 sửa binary **tại chỗ**, nên địa chỉ của một hàm ở C trùng với ở A. Vì vậy dùng chung file
ground truth của A cho C.

**C khác A ở đâu** (số liệu lấy từ `summary*.csv`):

| Biến thể | Binary C so với A | Context stage 0 thêm vào (`recovered_anchors.json`, cả 10 binary) |
|---|---|---|
| `fla` | Patch nhảy thẳng tới khối thật: 12.985 hàm flatten, 11.087 hàm (85,4%) gỡ hết | 103 chuỗi (60 từ tham số lời gọi API, 30 trên heap, 13 trong image), 0 import |
| `bcf` | 432.128 lệnh đọc 8.242 biến opaque được đổi thành hằng 0. Nhờ vậy IDA tự rút gọn opaque predicate | 103 chuỗi, 0 import |
| `all` | Cả hai: 14.425 hàm flatten, 11.882 hàm (82,4%) gỡ hết; 441.100 lệnh đọc opaque được patch | 103 chuỗi, 0 import |
| `sub` | Bản hiện tại **giống hệt A**. Sau khi dựng lại với `sub_simplify.py`: các mẫu substitution được viết lại về phép toán gốc (62–92% số lệnh thừa) | 102 chuỗi, 0 import |
| `string_import` | **Giống hệt A**: không có gì để patch | 436 chuỗi (161 từ tham số lời gọi API, 175 trên heap, 100 trong image) và 12 import (`setlocale`, `getopt_long`, `signal`, `getpid`; 10 qua `dlsym`, 2 qua `call_target`) |

Với `string_import` (và `sub` khi chưa dựng lại), mọi khác biệt giữa C và A đều đến từ bước 3. Bản `all` sau khi
dựng lại cũng có thêm bước gỡ substitution.

## 2. Thiết lập thí nghiệm

| Thành phần | Giá trị | Lý do |
|---|---|---|
| Truy vấn | 50 tên hàm cố định (seed cố định), lấy đều từ 10 chương trình | Dùng **cùng 50 tên** cho cả 5 biến thể và mọi điều kiện, để kết quả so sánh được trực tiếp |
| Điều kiện chọn hàm truy vấn | Có cùng tên trong A (cả 5 biến thể) và B; không phải hàm CRT/thunk (`_start`, `_init`, `frame_dummy`, ...) hay hàm Tigress thêm vào (`*_i$nit`, `_3_stringEncoder`, ...); kích thước ở bản clean ≥ 50 byte | Bỏ hàm quá nhỏ, vốn dễ trùng ngẫu nhiên. Tên hàm của `string_import` gần như trùng hết với B: ví dụ `nm` có 2.010/2.015 tên của B, các tên thừa đều do Tigress sinh ra |
| Tập ứng viên | Toàn bộ hàm (đã lọc như trên) của binary clean **cùng chương trình** trong B | Giống bài toán RQ4: tìm bản gốc của một hàm trong một tập lớn |
| Nhãn | Cùng tên hàm (theo ground truth) → dương, ngược lại → âm | |
| Truy xuất | HermesSim + Context, hệ số α của tác giả (`saved/Binkit-1.0-dataset/pairs/train/model2best_prop-250530.json`) | Cấu hình truy xuất của Co²FuLL |
| Top-K | 5 | Như bài báo và RQ2–RQ4 |
| LLM | `qwen2.5-coder-14b-8k` (Ollama), prompt **Few-Shot**, `top_p=1.0`, `temperature=0.0` | Cùng cấu hình với RQ3/RQ4 (F2 cao nhất ở RQ2) |
| Số cặp gửi LLM | 50 truy vấn × 5 ứng viên × 5 biến thể × 2 điều kiện (A, C) = **2.500 cặp**. Ablation "C − bước 3" thêm tối đa 1.250 cặp | Khoảng 15–25 giây/cặp → khoảng 12 giờ cho A và C. Nhiều cặp Top-5 trùng giữa các điều kiện thì chỉ cần hỏi LLM một lần. Có thể giảm còn 30 truy vấn nếu cần |

## 3. Luồng chạy (dùng chung cho RQ5 và RQ6)

Ký hiệu `<S>` là tên một tập trong `DBs/`: `RQ56_A_<variant>`, `RQ56_C_<variant>` hoặc `RQ56_B`.
`<variant>` là một trong `sub`, `bcf`, `fla`, `all`, `string_import`. RQ6 chỉ cần chạy các bước này khi D
khác B (xem [`../RQ6/README.md`](../RQ6/README.md)). Các bước 1–4 chạy riêng cho **mỗi** `<S>`. Bước 5–8
chạy một lần cho mỗi điều kiện.

| Bước | Việc | Code | Đầu vào → Đầu ra |
|---|---|---|---|
| 0 | Dựng tập A–D và `string_import` | `Data_RQ5_RQ6/build_sets.py`, `Data_RQ5_RQ6/build_string_import.py` (**đã chạy**) | `Data_advance/` → `Data_RQ5_RQ6/` |
| 0' | Đưa binary vào `DBs/` theo cấu trúc Co²FuLL cần (`DBs/<S>/<a2ps\|binutils>/<bin>`, symlink) | `python stage_rq56.py [--sets ...]` | `Data_RQ5_RQ6/` → `DBs/RQ56_<...>/` |
| 1 | Tạo IDB | `python IDA_scripts/cli_idbs.py -p DBs/<S>` | binary → `IDBs/<S>/.../<bin>.i64` |
| 2 | Tạo dependency graph (context) | `python IDA_scripts/IDA_DG/cli_DG.py -p DBs/<S>` | `.i64` → `DBs/<S>-DGs/.../<bin>.dg` |
| 3 | *(chỉ C, D)* Bổ sung context từ stage 0 | `preprocessing/augment_dg.py` (**đã có**, lệnh ở dưới) | `.dg` gốc + `recovered_anchors.json` + `.i64` → `DBs/<S>_s0-DGs/.../<bin>.dg` |
| 4a | Xuất pseudocode (IDA Hex-Rays) | `python IDA_scripts/IDA_code/cli_code.py -input <json {idb_path: [ea, ...]}>`. Danh sách cho 9 tập OLLVM + B: `Experiment/RQ5/data/rq56_idb_path2func_eas.json` (90 IDB). Cần thêm 20 IDB của `string_import` | → `DBs/<S>-top_k_code/.../<bin>.json`, cùng định dạng `DBs/Binkit-1.0-normal-strip-top_k_code/` |
| 4b | Sinh embedding HermesSim (+ model khác nếu có) | Theo repo HermesSim | → `{"<bin>@0x<ea>": vector}` (`.pkl`) |
| 5 | Chọn truy vấn và dựng cặp | **Cần viết**: `Experiment/scripts/rq56_make_queries.py` (đọc `ground_truth/`, áp điều kiện ở mục 2) | → `Experiment/RQ5/data/queries.csv` |
| 6 | Truy xuất HermesSim+Context, lấy Top-5 | **Cần viết**: `Experiment/scripts/rq56_retrieval.py`, sửa từ `Experiment/scripts/rq4_table3.py` (đã có code tính độ tương đồng model + context với α của tác giả). Context của C đọc từ `DBs/RQ56_C_<variant>_s0-DGs/`; ablation "C − bước 3" đọc từ `DBs/RQ56_C_<variant>-DGs/` | → `ranks_<cond>.csv`, `top5_<cond>.csv` (cột như `DBs/xm-full_top5-250515.csv`: `bin_name_1, fva_1, func_name_1, bin_name_2, fva_2, func_name_2, db_type, label, *-sim`) |
| 7 | LLM xác minh Top-5 | `llm_judgement.py`, prompt `few_shot`, `top_p=1.0`, `temperature=0.0`. **Cần chỉnh**: `FUNC_KEY2CODE` đang cố định đọc `DBs/Binkit-1.0-normal-strip-top_k_code/` → cho trỏ tới thư mục pseudocode của bước 4a. `LLM_exp.py` chỉ có `prompt_exp` / `setting_exp` (chạy nhiều prompt/cấu hình), nên nên gọi `llm_judgement.main` qua một wrapper nhỏ chỉ chạy Few-Shot | `top5_<cond>.csv` → `saved/.../rq56/<model>/few_shot-pseudo_code/<cặp>.json` |
| 8 | Tính chỉ số | **Cần viết**: `Experiment/scripts/rq56_metrics.py`, dùng lại `parse()` của `Experiment/scripts/compute_rq_metrics.py` và `utils/metric.py` | → `Experiment/RQ5/data/metrics.csv`, `RQ5_report.md` |

Trong đó `<cond>` là `A_<variant>`, `C_<variant>` hoặc `C-noaug_<variant>`: 10 điều kiện chính, thêm 5
điều kiện ablation.

### Lệnh cho phần còn thiếu

Chạy từ thư mục gốc repo. IDA dùng biến `IDA_PATH`. Bước 1–2 cần env có `cptools` (env Co²FuLL).
Bước 3 dùng venv của stage 0.

```bash
export IDA_PATH=/path/to/idat64

# 0'. symlink tập string_import vào DBs/ (các tập khác đã có)
python stage_rq56.py --sets A_string_import C_string_import

# 1–2. IDB và .dg cho string_import (các tập OLLVM + B đã xong; script bỏ qua file đã có)
for S in RQ56_A_string_import RQ56_C_string_import; do
  python IDA_scripts/cli_idbs.py -p DBs/$S
  python IDA_scripts/IDA_DG/cli_DG.py -p DBs/$S
done

# 3. bổ sung context stage 0 vào .dg của C (giữ nguyên .dg gốc để làm ablation)
source ~/venvs/co2full_preproc/bin/activate
for v in sub bcf fla all string_import; do
  for idb in IDBs/RQ56_C_$v/*/*.i64; do
    proj=$(basename "$(dirname "$idb")"); bin=$(basename "$idb" .i64)
    mkdir -p "DBs/RQ56_C_${v}_s0-DGs/$proj" "Experiment/RQ5/data/augment/$v"
    python preprocessing/augment_dg.py \
      --dg "DBs/RQ56_C_$v-DGs/$proj/$bin.dg" \
      --anchors "Data_RQ5_RQ6/C/$v/stage0/$bin/recovered_anchors.json" \
      --idb "$idb" \
      --out "DBs/RQ56_C_${v}_s0-DGs/$proj/$bin.dg" \
      --report "Experiment/RQ5/data/augment/$v/$bin.json"
  done
done
```

* `augment_dg.py` chạy IDA (`anchor_facts.py`) trên **chính IDB** đã xuất `.dg`. Cách này lấy các xref tới
  từng anchor, nhờ đó gắn chuỗi và import vào đúng hàm dùng chúng. Sau đó script thêm node và cạnh vào `.dg`,
  không sửa code Co²FuLL.
* Đầu vào là `recovered_anchors.json`, **không phải** `recovered_strings.json`. Bước "adapter gọi
  `inject_context.py::merge_from_output_dir`" của bản thiết kế cũ đã được thay bằng `augment_dg.py`.
* File `--report` ghi lại số anchor được giữ, số node/cạnh thêm vào, và lý do bỏ từng anchor: output của
  chương trình, không hàm nào dùng, nằm trong biến số nguyên, ... Nên tổng hợp các file này vào báo cáo
  để giải thích kết quả của `sub` và `string_import`.

**Về context:** tập C có thể khác A theo hai đường. Một là binary đã sạch, ảnh hưởng embedding và
pseudocode. Hai là import/chuỗi khôi phục được, ảnh hưởng context. Điều kiện "C − bước 3" tách riêng
tác dụng của đường thứ hai. Với `string_import` (và `sub` khi chưa dựng lại), điều kiện này phải cho kết quả **trùng A**, vì
binary giống hệt nhau. Đây là một phép kiểm tra pipeline.

## 4. Chỉ số đo

Báo cáo **tách theo từng biến thể** (`sub`, `bcf`, `fla`, `all`, `string_import`) và thêm một dòng gộp cho
4 biến thể OLLVM.

| Nhóm | Chỉ số | Cách tính |
|---|---|---|
| Truy xuất | **Recall@1, Recall@5, MRR** | Từ hạng của hàm đúng trong tập ứng viên (như RQ1) |
| LLM xác minh (trên các cặp Top-5) | **Precision, Recall, F2** (β = 2, như bài báo) | Chỉ tính các câu trả lời có thẻ `<same_source>` hợp lệ |
| | Tỉ lệ câu trả lời sai định dạng | Không có thẻ `<same_source>yes/no</same_source>` |
| | **Tỉ lệ prompt vượt 8.192 token** | Ước lượng bằng tokenizer (ví dụ `utils.tool_function.get_tokenizer_num`). Ollama **tự cắt** prompt quá dài mà không báo lỗi, nên pseudocode obfuscate rất dài sẽ bị cắt mất phần sau |
| Toàn pipeline (như RQ4 / Bảng III) | **P, R, F2 với K=5; Nv** | Nv = số ứng viên LLM trả lời "yes", tức số hàm người phân tích phải xem |
| Chẩn đoán stage 0 (giải thích kết quả) | Tỉ lệ detect, số hàm flatten / gỡ hết, số biến opaque, số lệnh đọc opaque đã patch, số import/chuỗi khôi phục, thời gian stage 0 | `Data_RQ5_RQ6/summary.csv`, `summary_string_import.csv` |
| | Số anchor được giữ / bị bỏ khi bổ sung context, số hàm truy vấn có context mới | `Experiment/RQ5/data/augment/<variant>/*.json` (bước 3) |
| | Độ dài pseudocode của hàm truy vấn (số dòng, số token) ở A so với C | Từ bước 4a |

Trình bày chính: một bảng 5 biến thể × {A, C} × {Recall@5, F2 LLM, F2 toàn pipeline}, kèm cột Δ (C − A),
và một bảng phụ cho ablation "C − bước 3".

## 5. Điều cần lưu ý khi viết báo cáo

* **Cấu hình stage 0 khi dựng C (2026-12-01):**
  * **FLOSS tắt.** Từ bản này FLOSS là tuỳ chọn (cờ `--floss`, mặc định tắt). Chuỗi khôi phục chỉ đến
    từ Qiling (chạy chương trình). Bản dựng trước có bật FLOSS nhưng FLOSS hết thời gian 600 giây ở
    phần lớn binary lớn, nên mất ít chuỗi.
  * **Số lần chạy Qiling khác nhau giữa các biến thể.** Các biến thể OLLVM chạy **một lần**, không tham số.
    `string_import` chạy **4 lần**: không tham số, `--help`, `--version`, và một lần có stdin. Nhờ vậy
    phần lớn chuỗi Tigress mã hoá trong `main()` đều được giải mã. So sánh số chuỗi giữa hai nhóm cần
    nhớ điều này.
  * Thời gian stage 0 mỗi binary (min / trung vị / max): `sub` 0,4 / 31 / 48 s; `bcf` 0,8 / 88 / 122 s;
    `fla` 1,2 / 147 / 206 s; `all` 4 / 550 / 747 s; `string_import` 1 / 26 / 42 s.
* **Chỉ `-O0`.** Bộ gỡ flatten chưa hỗ trợ `-O2` (state nằm trong thanh ghi). Xem mục "Giới hạn"
  trong [`preprocessing/README.md`](../../preprocessing/README.md).
* **`sub` cần dựng lại C.** Từ 2026-12-03, detect nhận ra `sub` (tín hiệu `sub_pattern`: 10/10 `sub` và `all`, 0/10
  clean/`bcf`/`fla`/`string_import`), và stage 0 viết lại các mẫu substitution. Bản C/sub và C/all trong
  `Data_RQ5_RQ6` được dựng trước bước này, nên phải dựng lại (mục 6 của `Data_RQ5_RQ6/README.md`), rồi tạo lại IDB, `.dg`
  và pseudocode của `RQ56_C_sub`, `RQ56_C_all`. Phần còn sót sau khi viết lại (8–38% số lệnh thừa) được ghi ở mục
  "Giới hạn" của `preprocessing/README.md`.
* **Detect gần như không nhận ra `string_import`:** chỉ 1/10 binary bị nhận là obfuscate (`fixnt`,
  tín hiệu `low_strings`). C được dựng bằng `--force`. Nếu chạy stage 0 bình thường, không ép, thì 9/10
  binary sẽ bị bỏ qua, và C sẽ trùng A. Báo cáo cần nói rõ kết quả `string_import` là **giới hạn trên**,
  chỉ đạt được khi detect hoạt động đúng.
* **Tigress chỉ mã hoá chuỗi và giấu import trong `main()`.** Mỗi binary chỉ có 1–2 API bị giấu
  (`setlocale`, `getopt_long`, `signal`, `getpid`). Context của đa số hàm khác không bị obfuscate, nên
  hiệu ứng của bước 3 sẽ tập trung ở `main` và các hàm gần nó trong call graph. Nên báo cáo thêm kết quả
  riêng cho các hàm truy vấn mà context có thay đổi.
* **Compiler khác nhau:** clean là clang 4.0.0, OLLVM là O-LLVM 4.0.1, `string_import` là clang 23.1.5.
  Một phần khác biệt giữa truy vấn và ứng viên đến từ đây. Phần này giống nhau giữa A và C, nên không ảnh
  hưởng tới Δ. Tuy vậy, **không nên so sánh trực tiếp** giá trị tuyệt đối của `string_import` với các
  biến thể OLLVM.
* **Ứng viên là B, không phải D.** Ở thực tế, bước detect sẽ bỏ qua binary clean (0/10 bị nhận nhầm),
  nên ứng viên mà Co²FuLL thấy chính là B. RQ6 kiểm tra xem điều đó có đúng không (detect có nhận
  nhầm không, và nếu ép chạy thì D có khác B không).
* Bài báo **không có** RQ này. Đây là phần mở rộng của nhóm.

## 6. Đầu ra mong đợi (`Experiment/RQ5/data/`)

| File | Nội dung |
|---|---|
| `rq56_idb_path2func_eas.json` (đã có, cần thêm `string_import`) | Đầu vào bước 4a: IDB → danh sách địa chỉ hàm cần xuất pseudocode |
| `augment/<variant>/<bin>.json` | Báo cáo bước 3 cho mỗi binary C |
| `queries.csv` | 50 truy vấn: chương trình, tên hàm, địa chỉ trong A/C và B, kích thước |
| `ranks_<cond>.csv` | Hạng của hàm đúng cho mỗi truy vấn |
| `top5_<cond>.csv` | Top-5 theo định dạng Co²FuLL (đầu vào của LLM) |
| `llm_<cond>.csv` | Mỗi cặp: nhãn, câu trả lời, giải thích, số token prompt |
| `metrics.csv` | Bảng chỉ số ở mục 4 |
| `../RQ5_report.md` | Báo cáo, theo mẫu RQ1–RQ4 |
