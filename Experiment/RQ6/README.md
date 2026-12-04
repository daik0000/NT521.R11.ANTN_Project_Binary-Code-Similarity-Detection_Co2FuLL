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
Khác ở chỗ: phần binary rút ra được **trực tiếp từ dữ liệu**, không cần chạy IDA hay LLM (nếu đầu vào của
Co²FuLL không đổi thì kết quả không đổi). Chỉ phần context bổ sung mới phải chạy pipeline.

| Đầu vào của Co²FuLL | D so với B | Cần chạy pipeline? |
|---|---|---|
| Binary (→ IDB, embedding, pseudocode, `.dg` gốc) | **Giống hệt từng byte** (10/10) | Không: kết quả trùng B |
| Context bổ sung từ stage 0 (`recovered_anchors.json` → `augment_dg.py`) | Có thể khác: stage 0 khôi phục 59 chuỗi (104 anchor) trên 10 binary clean, phần lớn là chuỗi chương trình tự sinh lúc chạy. **Đã đo (2026-12-04): giữ 0/104 anchor, `.dg` của D trùng B** | Có: pipeline luôn có bước bổ sung context (bước 3 của RQ5), nên phải đo (phần 2b). Kết quả 0 anchor nên kết quả trùng B |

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
detect thấy `sub_pattern`, kể cả khi có `--force`, và tín hiệu này bằng 0 trên cả 10 binary clean. Phần 2b dùng truy
vấn từ C, nên cần IDB và `.dg` mới của `RQ56_C_sub` và `RQ56_C_all`; hai tập này đã được tạo lại ngày 2026-12-04, cùng
`.dg` có context của C (`DBs/RQ56_C_<v>_s0-DGs/`).

## 3. Kết quả đã có (2026-12-04)

| Phần | Chỉ số | Kỳ vọng | Kết quả |
|---|---|---|---|
| **1. Detect** | Số binary B bị nhận là obfuscate khi chưa ép | 0/10 | **0/10** |
| | *(tham khảo)* Tỉ lệ phát hiện đúng trên binary obfuscate (dòng C) | `sub`/`bcf`/`fla`/`all`: 10/10 | `sub`, `bcf`, `fla`, `all`: **10/10**; `string_import`: 1/10 |
| **2a. Khi ép chạy** | Số binary D khác B về byte; số hàm gỡ CFF, lệnh opaque, mẫu substitution bị patch | 0 | **0/10** binary khác; 0 / 0 / 0 |
| | Import/chuỗi khôi phục thêm | Báo cáo | 0 import, 59 chuỗi (104 anchor, phần lớn bị đánh dấu `generated`) |
| | Thời gian stage 0 thêm vào mỗi binary | Báo cáo | 0,4 / 30 / 47 s (min / trung vị / max; FLOSS tắt) |
| **2b. Context bổ sung** | Số anchor được giữ sau `augment_dg.py`; ΔR@5, ΔF2 của `D_<v>` so với RQ5 `C_<v>` | \|ΔF2\| ≤ 2 điểm % | **0/104 anchor được giữ** (10/10 binary). `.dg` của D trùng B về node, cạnh và thuộc tính, nên ΔR@5 = ΔF2 = 0 **chính xác** |

**Phần 2b đã có kết quả (2026-12-04).** `augment_dg.py` chạy trên IDB và `.dg` của B với `recovered_anchors.json`
của D (10/10 binary, khoảng 8 giây). Cả 104 anchor (đều là chuỗi, không có import) bị bỏ: 72 vì là chuỗi chương trình
tự sinh lúc chạy (`program_output`, ví dụ tên file tạm, đường dẫn `/home/.a2ps`), 32 vì không hàm nào dùng
(`unattached`). File trong `DBs/RQ56_D_s0-DGs/` khác byte với `DBs/RQ56_B-DGs/` chỉ vì được ghi lại; so đồ thị thì
node, cạnh và thuộc tính trùng hoàn toàn trên cả 10 binary.

Vì vậy điều kiện `D_<v>` có đúng mọi đầu vào của `C_<v>` (binary, embedding, pseudocode, `.dg` hai phía), nên kết quả
truy xuất và LLM trùng hoàn toàn. **Không cần chạy bước 3 của phần 2b.** Kết luận RQ6: stage 0 không làm thay đổi đầu
vào nào của Co²FuLL trên 10 binary clean, kể cả khi bị ép chạy.

**Việc còn lại:**

1. *(tuỳ chọn)* Chạy `D_<v>` bằng 3 script sau khi RQ5 có `C_<v>`, chỉ để kiểm tra pipeline: `rq56_llm.py` sẽ chép
   toàn bộ câu trả lời từ `C_<v>` và không hỏi LLM cặp nào.
2. **Viết báo cáo RQ6** từ bảng trên.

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
trùng hoàn toàn B. Phần này của kết quả Co²FuLL không đổi, kể cả với dữ liệu của RQ1–RQ4. Đây là kết luận
**chính xác**, không phải ước lượng thống kê. Phần còn lại là context bổ sung (phần 2b).

### Phần 2b: context bổ sung

Pipeline luôn bổ sung context từ stage 0 (bước 3 của RQ5). Nếu detect nhận nhầm một binary clean, binary đó cũng
được bổ sung context. Ở RQ5, binary clean là **tập ứng viên** (B), nên phần 2b đo xem context bổ sung trên tập ứng
viên có làm đổi kết quả không.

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

**Bước 2: xem số anchor được giữ** (trường `kept`) trong `Experiment/RQ6/data/augment/*.json`. Đây là lượng nhiễu
stage 0 đưa vào context của binary clean. Nếu bằng 0 ở cả 10 binary, context của D trùng B, nên bước 3 phải cho kết
quả `D_<v>` trùng hoàn toàn `C_<v>` (một phép kiểm tra pipeline). **Kết quả 2026-12-04: `kept` = 0 ở cả 10 binary.**

**Bước 3** (chỉ cần khi bước 2 có `kept` > 0; hiện không cần)**:** chạy điều kiện `D_<variant>` bằng 3 script của RQ5 (mục 5, bước 6–8 trong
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

## 5. Lưu ý

* `--force` chỉ để **mô phỏng** detect nhận nhầm. Khi chạy thực tế, binary bị coi là clean được bỏ qua hoàn toàn:
  stage 0 chỉ copy nguyên file.
* Detect thận trọng giúp binary clean an toàn (0/10 nhận nhầm), nhưng làm `string_import` mất phần lợi của stage 0
  khi chạy không ép (1/10 được nhận ra; xem mục 7 của [`../RQ5/README.md`](../RQ5/README.md)).
* D được xử lý cùng cấu hình với C OLLVM: FLOSS tắt, Qiling chạy một lần.
* Chỉ có x86-64, `-O0`, và 10 binary clean: cỡ mẫu nhỏ cho một tỉ lệ nhận nhầm, cần nói rõ khi báo cáo.

## 6. Đầu ra (`Experiment/RQ6/data/`)

| File | Nội dung |
|---|---|
| `augment/<bin>.json` | Báo cáo `augment_dg.py` cho D (phần 2b, bước 1). **Đã có** (10 file, 2026-12-04) |
| `pairs_D_<v>.pkl.gz`, `ranks_D_<v>.csv`, `top5_D_<v>.csv` | `rq56_retrieval.py` (phần 2b, bước 3) |
| `metrics.csv` | `rq56_metrics.py`: D so với C |
