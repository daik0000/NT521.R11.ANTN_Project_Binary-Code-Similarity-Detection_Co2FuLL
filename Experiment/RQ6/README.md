# RQ6 — Stage 0 có làm thay đổi kết quả của Co²FuLL trên binary clean không?

> **RQ6.** Bước detect của stage 0 có nhận ra đúng binary clean để bỏ qua không? Và nếu detect nhận
> nhầm (mô phỏng bằng `--force`), stage 0 có làm thay đổi đầu vào, và do đó kết quả, của Co²FuLL không?

| | Tập | Nội dung |
|---|---|---|
| **Base** | B | Binary clean (BinKit) → Co²FuLL |
| **So sánh** | D | Tập B → stage 0 (`--force`) → Co²FuLL |

---

## 1. Ý tưởng

RQ1–RQ4 được làm trên binary clean. Muốn thêm stage 0 vào trước Co²FuLL mà không làm sai các kết quả đó, cần
chỉ ra hai điều:

1. **Detect bỏ qua binary clean.** Khi đó Co²FuLL nhận đúng đầu vào cũ.
2. **Kể cả khi detect nhận nhầm, stage 0 cũng không làm hỏng đầu vào.** D (ép chạy) vẫn giống B.

Stage 0 **đã chạy xong** cho D (`Data_RQ5_RQ6/D/`). Như RQ5, RQ6 chỉ đưa dữ liệu có sẵn qua pipeline Co²FuLL cũ.
Khác ở chỗ: phần lớn câu trả lời rút ra được **trực tiếp từ dữ liệu**, không cần chạy IDA hay LLM. Nếu đầu vào
của Co²FuLL không đổi thì kết quả không đổi.

| Đầu vào của Co²FuLL | D so với B | Cần chạy pipeline? |
|---|---|---|
| Binary (→ IDB, embedding, pseudocode, `.dg` gốc) | **Giống hệt từng byte** (10/10) | Không: kết quả trùng B |
| Context bổ sung từ stage 0 (`recovered_anchors.json` → `augment_dg.py`) | Có thể khác: stage 0 khôi phục 59 chuỗi (104 anchor) trên 10 binary clean, phần lớn là chuỗi chương trình tự sinh lúc chạy | Chỉ khi pipeline có bước bổ sung context **và** còn anchor được giữ lại (phần 2b) |

## 2. Dữ liệu

Chi tiết ở [`Data_RQ5_RQ6/README.md`](../../Data_RQ5_RQ6/README.md).

| Đường dẫn | Nội dung |
|---|---|
| `Data_RQ5_RQ6/B/*.elf.strip` | 10 binary clean (BinKit, clang 4.0.0, x86-64, `-O0`), đã strip |
| `Data_RQ5_RQ6/D/*.elf.strip` | Cùng 10 binary sau stage 0 `--force`; cùng tên file, cùng địa chỉ hàm với B |
| `Data_RQ5_RQ6/D/stage0/<bin>/stage0_report.json` | `detection`: kết quả detect **trước khi** bị ép; `deobfuscation`: những gì đã patch |
| `Data_RQ5_RQ6/D/stage0/<bin>/recovered_anchors.json` | Import/chuỗi khôi phục, kèm nơi dùng. Đầu vào của `augment_dg.py` |
| `Data_RQ5_RQ6/summary.csv` (dòng `set = D`) | `detected_without_force`, `signals`, `flattened_funcs`, `opaque_loads_patched`, `sub_rewrites`, `recovered_strings`, `seconds` |

Vì D giống hệt B, **dùng lại IDB, `.dg`, pseudocode và embedding của B** (`IDBs/RQ56_B`, `DBs/RQ56_B-*`,
`DBs/RQ56-embedding/RQ56_B_hermessim.pkl`). Không tạo `RQ56_D` trong `DBs/`, và không có IDB nào của D phải tạo lại.

Lần dựng lại C `sub`/`all` ngày 2026-12-03 không đụng tới B hay D: bước gỡ instruction substitution chỉ chạy khi
detect thấy `sub_pattern`, kể cả khi có `--force`, và tín hiệu này bằng 0 trên cả 10 binary clean. Bước tạo lại IDB
của `RQ56_C_sub` và `RQ56_C_all` (mục 5 của [`../RQ5/README.md`](../RQ5/README.md)) chỉ ảnh hưởng tới RQ6 ở phần 2b,
vì phần đó dùng truy vấn từ C.

## 3. Kết quả đã có (2026-12-03)

| Phần | Chỉ số | Kỳ vọng | Kết quả |
|---|---|---|---|
| **1. Detect** | Số binary B bị nhận là obfuscate khi chưa ép | 0/10 | **0/10** |
| | *(tham khảo)* Tỉ lệ phát hiện đúng trên binary obfuscate (dòng C) | `sub`/`bcf`/`fla`/`all`: 10/10 | `sub`, `bcf`, `fla`, `all`: **10/10**; `string_import`: 1/10 |
| **2a. Khi ép chạy** | Số binary D khác B về byte; số hàm gỡ CFF, lệnh opaque, mẫu substitution bị patch | 0 | **0/10** binary khác; 0 / 0 / 0 |
| | Import/chuỗi khôi phục thêm | Báo cáo | 0 import, 59 chuỗi (104 anchor, phần lớn bị đánh dấu `generated`) |
| | Thời gian stage 0 thêm vào mỗi binary | Báo cáo | 0,4 / 30 / 47 s (min / trung vị / max; FLOSS tắt) |
| **2b. Context bổ sung** | Số anchor được giữ sau `augment_dg.py`; nếu > 0: ΔR@5, ΔF2 so với RQ5 `C_<v>` | \|ΔF2\| ≤ 2 điểm % | Chưa chạy |
| **4. Mở rộng detect** | Tỉ lệ nhận nhầm trên dữ liệu BinKit cũ, theo mức tối ưu | Báo cáo | Chưa chạy |

## 4. Các bước chạy

Chạy từ thư mục gốc repo. `PY=~/miniconda3/envs/co2full-public/bin/python` (env Co²FuLL).

### Phần 1 và 2a: chỉ đọc dữ liệu (không cần IDA)

```bash
cd Data_RQ5_RQ6
# (1) detect có nhận nhầm binary clean không?
python3 -c "import csv; r=[x for x in csv.DictReader(open('summary.csv')) if x['set']=='D']; \
print(sum(x['detected_without_force']=='True' for x in r), '/', len(r), 'clean binaries flagged')"
# (2a) ép chạy có đổi byte nào không?
for f in B/*.strip; do cmp -s "$f" "D/$(basename "$f")" && echo "same  $f" || echo "DIFF  $f"; done
cd ..
```

Nếu (1) = 0/10 và (2a) toàn `same` (kết quả hiện tại), thì binary, IDB, embedding, pseudocode và `.dg` gốc của D
trùng hoàn toàn B. Kết quả Co²FuLL không đổi, kể cả với dữ liệu của RQ1–RQ4. Đây là kết luận **chính xác**, không
phải ước lượng thống kê.

### Phần 2b: context bổ sung (chỉ khi RQ5 dùng bước 3)

Trong pipeline thật, nếu detect nhận nhầm một binary clean thì binary đó cũng được bổ sung context. Ở RQ5, binary
clean là **tập ứng viên** (B). Phần 2b đo xem context bổ sung trên tập ứng viên có làm đổi kết quả không.

**Bước 1: bổ sung context cho D**, dùng IDB và `.dg` của B:

```bash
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
deactivate
```

**Bước 2: xem số anchor còn lại** (trường `kept`) trong `Experiment/RQ6/data/augment/*.json`. Nếu bằng 0 ở cả 10
binary, context của D trùng B, và kết luận "không ảnh hưởng" vẫn chính xác. Dừng ở đây.

**Bước 3: nếu còn anchor**, chạy điều kiện `D_<variant>` bằng 3 script của RQ5 (mục 5, bước 6–8 trong
[`../RQ5/README.md`](../RQ5/README.md)). `D_<v>` giống hệt `C_<v>` của RQ5, chỉ đổi `.dg` phía ứng viên:

| Điều kiện | Truy vấn | `.dg` phía truy vấn | `.dg` phía ứng viên | Embedding, pseudocode |
|---|---|---|---|---|
| Base: RQ5 `C_<v>` | C | `DBs/RQ56_C_<v>_s0-DGs/` | `DBs/RQ56_B-DGs/` | Của C và B |
| So sánh: `D_<v>` | C | `DBs/RQ56_C_<v>_s0-DGs/` | `DBs/RQ56_D_s0-DGs/` | Của C và B (D giống hệt B) |

```bash
# cần chạy RQ5 C_<v> trước (bước 6–7 của RQ5)
$PY Experiment/scripts/rq56_retrieval.py --conds D_sub D_bcf D_fla D_all D_string_import
$PY Experiment/scripts/rq56_llm.py      --conds D_sub D_bcf D_fla D_all D_string_import
$PY Experiment/scripts/rq56_metrics.py
```

* `rq56_retrieval.py` dùng lại `queries.csv` của RQ5 và ghi `ranks_D_<v>.csv`, `top5_D_<v>.csv` vào
  `Experiment/RQ6/data/`. Cột `cand_ctx_changed` của `ranks_D_<v>.csv` đánh dấu truy vấn có **ứng viên đúng** bị
  đổi context.
* `rq56_llm.py` chép sẵn câu trả lời của các cặp đã hỏi ở `C_<v>` (cùng pseudocode), nên chỉ hỏi các cặp Top-5 **mới**.
* `rq56_metrics.py` ghi `Experiment/RQ6/data/metrics.csv`: mỗi biến thể một dòng, gồm chỉ số của `C_<v>`, `D_<v>`
  và các cột `d(D-C)`.

Báo cáo ΔR@5 và ΔF2 trên toàn bộ truy vấn, và riêng trên các truy vấn có `cand_ctx_changed = True`.

### Phần 4 (mở rộng): detect trên nhiều binary clean hơn

10 binary là cỡ mẫu nhỏ cho một tỉ lệ nhận nhầm. Detect chạy vài giây mỗi binary và không cần IDA, nên có thể chạy
trên dữ liệu cũ `DBs/Binkit-1.0-normal-strip-binaries/`:

```bash
source ~/venvs/co2full_preproc/bin/activate
cd preprocessing
python -c "
import glob, collections
from detect import analyze_signals
c = collections.Counter()
for p in glob.glob('../DBs/Binkit-1.0-normal-strip-binaries/*/*x86_64*.strip'):
    s = analyze_signals(p); c[s['is_obfuscated']] += 1
    if s['is_obfuscated']: print(p, [k for k, v in s['signals'].items() if v])
print(c)"
```

Nên báo cáo tỉ lệ nhận nhầm theo từng mức tối ưu (`O0`–`O3`) và từng tín hiệu. Phần quét mã (`cff_pattern`,
`bcf_pattern`, `sub_pattern`) chỉ hỗ trợ x86/x86-64; với ARM/MIPS chỉ có các tín hiệu entropy, import và chuỗi.

## 5. Lưu ý

* `--force` chỉ để **mô phỏng** detect nhận nhầm. Khi chạy thực tế, binary bị coi là clean được bỏ qua hoàn toàn:
  stage 0 chỉ copy nguyên file.
* Detect thận trọng giúp binary clean an toàn (0/10 nhận nhầm), nhưng làm `string_import` mất phần lợi của stage 0
  khi chạy không ép (1/10 được nhận ra; xem mục 7 của [`../RQ5/README.md`](../RQ5/README.md)).
* D được xử lý cùng cấu hình với C OLLVM: FLOSS tắt, Qiling chạy một lần.
* Phần 1–2 chỉ có x86-64, `-O0`. Phần 4 mở rộng ra mọi kiến trúc và mức tối ưu có trong dữ liệu cũ.

## 6. Đầu ra (`Experiment/RQ6/data/`)

| File | Nội dung |
|---|---|
| `augment/<bin>.json` | Báo cáo `augment_dg.py` cho D (phần 2b, bước 1) |
| `pairs_D_<v>.pkl.gz`, `ranks_D_<v>.csv`, `top5_D_<v>.csv` | `rq56_retrieval.py` (phần 2b, bước 3) |
| `metrics.csv` | `rq56_metrics.py`: D so với C |
| `detect_binkit.csv` | Kết quả phần 4 |
