# RQ6 — Stage 0 có làm thay đổi kết quả của Co²FuLL trên binary clean không?

> **RQ6.** Bước detect của stage 0 có nhận ra đúng binary clean để bỏ qua không? Và nếu detect nhận
> nhầm (mô phỏng bằng `--force`), stage 0 có làm thay đổi đầu vào, và do đó kết quả, của Co²FuLL không?

| | Tập | Nội dung |
|---|---|---|
| **Base** | B | Binary clean (BinKit) → Co²FuLL |
| **So sánh** | D | Tập B → stage 0 (`--force`) → Co²FuLL |

**Lập luận:** RQ1–RQ4 được làm trên binary clean (dữ liệu cũ). Muốn đưa stage 0 vào pipeline mà
không ảnh hưởng tới các kết quả đó, cần chứng minh hai điều:

1. **Detect hoạt động tốt:** binary clean bị bỏ qua, nên D giống B và Co²FuLL nhận đúng đầu vào cũ.
2. **Kể cả khi detect nhận nhầm, stage 0 cũng không làm hỏng:** D (ép chạy) vẫn giống, hoặc gần
   giống, B.

Không cần tập ứng viên riêng: nếu đầu vào của Co²FuLL không đổi thì kết quả không đổi. Chỉ khi đầu vào
thật sự khác (mục 3, phần 2b) mới phải chạy pipeline để đo mức chênh lệch.

**Trạng thái** (cập nhật 2026-12-03):

* **Phần 1 và 2a đã có kết quả, và kết luận không đổi:**
  * Detect nhận nhầm **0/10** binary clean.
  * Khi ép chạy, **10/10 binary D giống hệt B từng byte**: stage 0 không tìm thấy hàm flatten hay biến
    opaque nào để patch.
* **D đã được dựng lại bằng pipeline mới** (2026-12-02, commit `67a2d39`): FLOSS tắt, Qiling chạy một lần, có
  `recovered_anchors.json`. Kết quả phần 1 và 2a vẫn như trên. Stage 0 khôi phục được 59 chuỗi (104 anchor) cho
  cả 10 binary, phần lớn do chương trình tự sinh lúc chạy (đường dẫn, biến môi trường, mảnh của chúng).
* **Bước gỡ instruction substitution mới** (`preprocessing/sub_simplify.py`, 2026-12-03) không chạm vào D: nó chỉ
  chạy khi detect thấy `sub_pattern`, kể cả khi có `--force`, và tín hiệu này bằng 0 trên cả 10 binary clean. Dựng
  lại D bằng bản pipeline có bước này vẫn cho D giống hệt B.
* **Phần 2b chỉ cần khi nhóm bổ sung context stage 0 cho C ở RQ5** (bước 3 trong
  [`../RQ5/README.md`](../RQ5/README.md)). Khi đó bổ sung context cho D theo đúng cách đã làm với C (mục 3). Nếu
  không bổ sung context, kết quả Co²FuLL trên D trùng hoàn toàn với B, nên không cần chạy IDA hay LLM cho RQ6.
* Phần 4 (detect trên dữ liệu cũ, cỡ mẫu lớn) chưa chạy.

---

## 1. Dữ liệu đầu vào

Tất cả nằm trong [`Data_RQ5_RQ6/`](../../Data_RQ5_RQ6/README.md).

| Đường dẫn | Nội dung |
|---|---|
| `Data_RQ5_RQ6/B/*.elf.strip` | 10 binary clean (BinKit, clang 4.0.0, x86-64, `-O0`), đã strip |
| `Data_RQ5_RQ6/D/*.elf.strip` | Cùng 10 binary sau stage 0 `--force`. Cùng tên file, cùng địa chỉ hàm với B |
| `Data_RQ5_RQ6/D/stage0/<bin>/stage0_report.json` | `detection.is_obfuscated` + `detection.signals`: kết quả detect **trước khi** bị ép; `deobfuscation.unflatten`: số hàm flatten, số biến opaque, số patch |
| `Data_RQ5_RQ6/D/stage0/<bin>/recovered_imports.json`, `recovered_strings.json` | Import/chuỗi stage 0 khôi phục được |
| `Data_RQ5_RQ6/D/stage0/<bin>/recovered_anchors.json` | Import/chuỗi kèm nơi dùng. Đây là đầu vào của `augment_dg.py` |
| `Data_RQ5_RQ6/summary.csv` | Một dòng cho mỗi binary C/D, gồm `detected_without_force`, `signals`, `recovered_strings`, `flattened_funcs`, `opaque_globals`, `opaque_loads_patched`, `seconds` |

`summary_string_import.csv` không có dòng D: tập `string_import` không có bản clean riêng. Ứng viên của nó
là B, giống các biến thể OLLVM.

## 2. Chỉ số đo

| Phần | Chỉ số | Lấy từ đâu | Kỳ vọng | Kết quả hiện tại |
|---|---|---|---|---|
| **1. Detect** | **Tỉ lệ nhận nhầm** trên binary clean = số binary B có `detected_without_force = True` / 10 | `summary.csv` (dòng D) | 0/10 | **0/10** |
| | (tham khảo) Tỉ lệ phát hiện đúng trên binary obfuscate, theo từng loại | `summary.csv`, `summary_string_import.csv` (dòng C) | `bcf`/`fla`/`all`: 10/10 | `bcf`, `fla`, `all`: 10/10; `sub`: 0/10 trước đây, **10/10** với tín hiệu `sub_pattern` mới; `string_import`: 1/10 |
| **2a. Khi ép chạy** | Số binary D khác B về byte; số hàm bị patch (`flattened_funcs`), số lệnh đọc opaque bị patch | `cmp`, `summary.csv` | 0 | **0/10** binary khác; 0 hàm, 0 lệnh |
| | Số import/chuỗi khôi phục thêm so với import/chuỗi tĩnh | `recovered_*.json`, `stage0_report.json` | Báo cáo, không đặt ngưỡng | 0 import, 59 chuỗi (104 anchor, phần lớn bị đánh dấu `generated`) |
| | Thời gian stage 0 thêm vào mỗi binary | `summary.csv` (`seconds`) | Báo cáo | 0,4 / 30 / 47 s (min / trung vị / max; FLOSS tắt). Bản cũ có FLOSS: 8 / 621 / 630 s |
| **2b. Chỉ khi D ≠ B** (byte, hoặc context khi bổ sung import/chuỗi) | Trên đúng các hàm bị thay đổi: ΔRecall@5, ΔF2, tỉ lệ cặp LLM trả lời giống nhau. Thêm: số anchor được giữ sau bước bổ sung context (nhiễu do stage 0 đưa vào binary clean) | Chạy pipeline như RQ5 (mục 3 của [`../RQ5/README.md`](../RQ5/README.md)), truy vấn lấy từ B / D; báo cáo `augment_dg.py` | \|ΔF2\| ≤ 2 điểm phần trăm (chốt trước khi chạy) | Chưa chạy |

## 3. Luồng chạy

```bash
# Phần 1 + 2a: không cần IDA
cd Data_RQ5_RQ6
# (a) detect nhận nhầm?
python3 -c "import csv; r=[x for x in csv.DictReader(open('summary.csv')) if x['set']=='D']; \
print(sum(x['detected_without_force']=='True' for x in r), '/', len(r), 'clean binaries flagged')"
# (b) ép chạy có đổi byte nào không?
for f in B/*.strip; do cmp -s "$f" "D/$(basename "$f")" && echo "same  $f" || echo "DIFF  $f"; done
```

* Nếu (a) = 0/10 và (b) toàn `same`, **D giống hệt B**. Đây là kết quả hiện tại. Embedding, pseudocode và
  context từ IDA của D trùng hoàn toàn với B, nên kết quả Co²FuLL không đổi, kể cả với dữ liệu cũ của
  RQ1–RQ4. Kết luận được rút ra trực tiếp từ dữ liệu, không cần chạy IDA hay LLM cho RQ6.
* Nếu có binary `DIFF`, hoặc nhóm bổ sung context stage 0 cho C ở RQ5: chạy phần 2b như dưới đây.

**Phần 2b (khi bổ sung context):**

```bash
# bổ sung context: D giống hệt B, nên dùng lại IDB và .dg của B (không cần chạy IDA bước 1–2 cho D)
source ~/venvs/co2full_preproc/bin/activate
export IDA_PATH=/path/to/idat64
for idb in IDBs/RQ56_B/*/*.i64; do
  proj=$(basename "$(dirname "$idb")"); bin=$(basename "$idb" .i64)
  mkdir -p "DBs/RQ56_D_s0-DGs/$proj" Experiment/RQ6/data/augment
  python preprocessing/augment_dg.py \
    --dg "DBs/RQ56_B-DGs/$proj/$bin.dg" \
    --anchors "Data_RQ5_RQ6/D/stage0/$bin/recovered_anchors.json" \
    --idb "$idb" \
    --out "DBs/RQ56_D_s0-DGs/$proj/$bin.dg" \
    --report "Experiment/RQ6/data/augment/$bin.json"
done
```

* D được xử lý cùng cấu hình với C OLLVM: FLOSS tắt, Qiling chạy một lần.
* Sau bước này, `Experiment/RQ6/data/augment/*.json` cho biết bao nhiêu anchor còn lại trên binary clean.
  Nếu bằng 0 thì context của D trùng B, và kết luận "không ảnh hưởng" vẫn chính xác. Nếu khác 0, chạy
  bước 4–8 của RQ5 với truy vấn lấy từ B, so sánh context đọc từ `DBs/RQ56_B-DGs/` với context đọc từ
  `DBs/RQ56_D_s0-DGs/`, trên đúng các hàm có context bị thay đổi.

## 4. Mở rộng nên làm: kiểm tra detect trên nhiều binary clean hơn

10 binary là cỡ mẫu nhỏ cho một tỉ lệ nhận nhầm. Detect chạy nhanh (vài giây mỗi binary) và không cần
IDA, nên có thể chạy trên **dữ liệu cũ** đã có sẵn: `DBs/Binkit-1.0-normal-strip-binaries/` (binary
clean BinKit đã strip, nhiều kiến trúc và mức tối ưu).

```bash
source ~/venvs/co2full_preproc/bin/activate
cd preprocessing
python -c "
import sys, glob, collections
from detect import analyze_signals
c = collections.Counter()
for p in glob.glob('../DBs/Binkit-1.0-normal-strip-binaries/*/*x86_64*.strip'):
    s = analyze_signals(p); c[s['is_obfuscated']] += 1
    if s['is_obfuscated']: print(p, [k for k, v in s['signals'].items() if v])
print(c)"
```

Nên báo cáo tỉ lệ nhận nhầm **theo từng mức tối ưu** (`O0`–`O3`) và từng tín hiệu. Lưu ý: phần quét mã
(`cff_pattern`, `bcf_pattern`) chỉ hỗ trợ x86/x86-64; với ARM/MIPS chỉ có các tín hiệu entropy, import và chuỗi.

## 5. Điều cần lưu ý

* `--force` chỉ để **mô phỏng** detect nhận nhầm. Khi chạy thực tế, binary bị coi là clean được bỏ
  qua hoàn toàn: stage 0 chỉ copy nguyên file, không sinh ra gì khác.
* Ở trường hợp lý tưởng (D giống hệt B, không bổ sung context), kết luận "không ảnh hưởng" là
  **chính xác**, không phải ước lượng thống kê. Đó là lý do RQ6 không cần chạy pipeline cho mọi binary.
* Detect bỏ qua binary clean (0/10). Với tín hiệu `sub_pattern` mới, detect nhận đúng 10/10 binary `sub`, vẫn 0/10
  binary clean. `string_import` thì vẫn chỉ 1/10: detect thận trọng giúp binary clean an toàn, nhưng làm
  `string_import` mất phần lợi của stage 0 khi chạy không ép (xem mục 5 của [`../RQ5/README.md`](../RQ5/README.md)).
* Chỉ `-O0`, x86-64 cho phần 1–2; phần 4 mở rộng ra mọi kiến trúc và mức tối ưu có trong dữ liệu cũ.
