# RQ5 — Pipeline mới xử lý binary bị obfuscate tốt đến đâu?

> **RQ5.** Khi thêm stage 0 (deobfuscate) vào trước Co²FuLL, khả năng tìm đúng hàm của Co²FuLL
> trên binary bị obfuscate thay đổi thế nào so với khi không có stage 0?

| | Tập | Nội dung |
|---|---|---|
| **Base** | A | Binary obfuscate → Co²FuLL |
| **So sánh** | C | Tập A → stage 0 (`--force`) → Co²FuLL, có bổ sung context từ stage 0 (bước 3) |

---

## 1. Ý tưởng

Stage 0 **đã chạy xong**: tập C (và D cho RQ6) nằm sẵn trong [`Data_RQ5_RQ6/`](../../Data_RQ5_RQ6/README.md).
RQ5 không chạy lại stage 0. Việc còn lại là đưa A và C qua **pipeline Co²FuLL cũ, không sửa gì**, rồi so sánh
kết quả. Chênh lệch C − A chính là lợi ích stage 0 mang lại cho Co²FuLL.

Stage 0 tác động lên Co²FuLL theo hai đường:

| Đường | Stage 0 làm gì | Co²FuLL thấy khác ở đâu | Biến thể chịu ảnh hưởng |
|---|---|---|---|
| **Binary sạch hơn** | Gỡ CFF, patch opaque predicate (BCF), viết lại instruction substitution | IDB, rồi tới embedding, pseudocode (LLM) và `.dg` | `fla`, `bcf`, `sub`, `all` |
| **Context bổ sung** | Khôi phục import bị giấu và chuỗi bị mã hoá (`recovered_anchors.json`) | Chỉ `.dg` (context), qua `preprocessing/augment_dg.py` | Chủ yếu `string_import`. Các biến thể OLLVM gần như không có anchor hữu ích |

Với `string_import`, binary C giống hệt A, nên mọi khác biệt giữa C và A đều đến từ context bổ sung. Với các biến
thể OLLVM, khác biệt đến chủ yếu từ binary đã được làm sạch.

## 2. Dữ liệu

Chi tiết ở [`Data_RQ5_RQ6/README.md`](../../Data_RQ5_RQ6/README.md). Tóm tắt:

| Vai trò | Tập | Ghi chú |
|---|---|---|
| Truy vấn, base | `Data_RQ5_RQ6/A/<variant>/` | 5 biến thể × 10 binary |
| Truy vấn, so sánh | `Data_RQ5_RQ6/C/<variant>/` | **Cùng tên file, cùng địa chỉ hàm** với A |
| Context bổ sung (bước 3) | `Data_RQ5_RQ6/C/<variant>/stage0/<bin>/recovered_anchors.json` | |
| Tập ứng viên (pool) | `Data_RQ5_RQ6/B/` | Bản clean cùng chương trình, dùng chung cho mọi điều kiện |
| Nhãn | `Data_RQ5_RQ6/ground_truth/<variant>/`, `ground_truth/clean/` | Cùng tên hàm → dương |

`<variant>` là một trong `sub`, `bcf`, `fla`, `all`, `string_import`. Trong `DBs/` và `IDBs/`, mỗi tập có tên
`RQ56_<A|C>_<variant>` hoặc `RQ56_B`; dưới đây ký hiệu chung là `<S>`.

## 3. Trạng thái (2026-12-04)

| Bước | A `sub/bcf/fla/all` | C `bcf/fla` | C `sub/all` | B | A, C `string_import` |
|---|---|---|---|---|---|
| 0. Dữ liệu (stage 0) | ✅ | ✅ | ✅ dựng lại 2026-12-03 | ✅ | ✅ |
| 1. IDB | ✅ | ✅ | ✅ tạo lại 2026-12-04 | ✅ | ✅ 2026-12-04 |
| 2. `.dg` | ✅ | ✅ | ✅ tạo lại 2026-12-04 | ✅ | ✅ 2026-12-04 (A và C giống hệt nhau) |
| 3. Bổ sung context | — | ✅ 2026-12-04 | ✅ 2026-12-04 | — | ✅ 2026-12-04 (chỉ C) |
| 4. Pseudocode | `sub`, `bcf` 10/10; `fla` 9/10; `all` 2/10 | `bcf` 6/10, `fla` 7/10 | ❌ chưa có (bản cũ đã cất sang `*-top_k_code_old_20261203`) | **1/10** | ❌ chưa xuất |
| 5. Embedding HermesSim | ❌ | ❌ | ❌ | ❌ | ❌ |
| 6–8. Truy xuất, LLM, chỉ số | Script đã có, chờ bước 4–5 | | | | |

* **Bước 1–3 đã xong cho mọi tập.** C `sub`/`all` (dựng lại 2026-12-03 với bước gỡ instruction substitution, cả 20
  binary đổi byte) đã có IDB và `.dg` mới; bản cũ được cất sang `IDBs/RQ56_C_{sub,all}_old_20261203` và
  `DBs/RQ56_C_{sub,all}-DGs_old_20261203`. Địa chỉ hàm không đổi, nên danh sách hàm cho bước 4 vẫn dùng được.
* **Kết quả bước 3:** OLLVM giữ 0 anchor, nên `.dg` có context của C OLLVM trùng `.dg` gốc; chênh lệch C − A ở
  OLLVM chỉ đến từ binary đã làm sạch. `string_import` giữ 58/448 anchor trên cả 10 binary (chi tiết ở bước 3, mục 5).
* **Pseudocode còn thiếu** vì lần chạy ngày 2026-11-29 hết dung lượng đĩa giữa chừng
  (`Experiment/RQ5/data/step4a_ida_code.log`: `Not enough disk space to unpack database`, sau đó database IDA hỏng và
  IDA abort). Ngoài ra, `IDA_code.py` gốc dừng ở hàm extern đầu tiên (`decompile()` trả về `None`).
  `Experiment/scripts/rq56_ida_code.py` xử lý cả hai (bước 4, mục 5).
  * File `objcopy` của A `fla` rỗng (0 byte, sót lại từ lần đó). Script coi nó là thiếu và tự ghi đè khi chạy lại.
  * `rq56_idb_path2func_eas.json` đã đủ 110 IDB, gồm 20 IDB `string_import` (thêm ngày 2026-12-04).
* **Chưa có embedding.** Repo Co²FuLL chỉ có embedding dựng sẵn cho BinKit. Code sinh embedding nằm ở repo
  HermesSim, hiện chưa được cài trên máy.
* **Đã chọn 50 truy vấn:** `Experiment/RQ5/data/queries.csv` (seed 2026). Script bước 6–8 đã chạy thử trọn một
  vòng trên A_sub (context, 1 cặp LLM), rồi xoá kết quả thử.

### Việc còn lại (theo thứ tự)

1. **Xuất pseudocode còn thiếu (bước 4)** bằng `rq56_ida_code.py`: B 9 binary, A `fla` 1, A `all` 8, C `bcf` 4,
   C `fla` 3, C `sub`/`all` 20, `string_import` 20.
2. **Cài HermesSim và sinh embedding (bước 5)** cho 11 tập: `RQ56_B`, `RQ56_A_<v>`, `RQ56_C_<v>`. Trong lúc chờ,
   có thể chạy bước 6 với `--score context` để kiểm tra pipeline, nhưng kết quả chính phải dùng `model+context`.
3. **Chạy bước 6–8** cho 10 điều kiện `A_<v>`, `C_<v>`. Bước 7 tốn thời gian nhất: 10 điều kiện × 50 truy vấn × 5
   ứng viên = tối đa 2.500 cặp, khoảng 230 giây/cặp trên CPU (≈ 160 giờ với 1 luồng), trừ các cặp trùng.
4. **Viết `Experiment/RQ5/RQ5_report.md`** từ `metrics.csv`, `metrics_delta.csv`, `stage0_diag.csv`.

## 4. Thiết lập thí nghiệm

| Thành phần | Giá trị |
|---|---|
| Truy vấn | 50 tên hàm, 5 mỗi chương trình, seed 2026. **Cùng 50 tên** cho mọi biến thể và mọi điều kiện |
| Điều kiện chọn hàm truy vấn | Tên có đúng một lần trong B và trong A của cả 5 biến thể. Không phải hàm CRT (`_start`, `_init`, `frame_dummy`, ...) hay tên có `$` (Tigress). Kích thước ở bản clean ≥ 50 byte |
| Tập ứng viên | Mọi hàm của binary clean cùng chương trình trong B, cùng điều kiện lọc (CRT, `$`, ≥ 50 byte) |
| Nhãn | Cùng tên hàm theo ground truth → dương, còn lại → âm. Mỗi truy vấn có đúng một ứng viên đúng |
| Truy xuất | HermesSim + Context, hệ số α của tác giả (`saved/Binkit-1.0-dataset/pairs/train/model2best_prop-250530.json`, HermesSim: 0,6) |
| Top-K | 5 (đúng 5 cặp mỗi truy vấn; điểm bằng nhau thì xếp theo địa chỉ ứng viên) |
| LLM | `qwen2.5-coder-14b-8k` (Ollama), prompt Few-Shot, `top_p=1.0`, `temperature=0.0` (như RQ3/RQ4) |
| Số cặp gửi LLM | 50 × 5 × 5 biến thể × 2 (A, C) = 2.500 cặp. Chạy thử trên máy này (CPU): khoảng 230 giây/cặp, tức khoảng 6–7 ngày cho 2.500 cặp. Nên chạy trên GPU, hoặc giảm số truy vấn (`--per-program 3`) |

Điều kiện `<cond>` là `A_<variant>` hoặc `C_<variant>`. RQ6 thêm `D_<variant>`.

## 5. Chạy qua pipeline Co²FuLL

Chạy từ thư mục gốc repo. Có hai môi trường Python:

* **env Co²FuLL** (`~/miniconda3/envs/co2full-public/bin/python`, có `cptools`): dùng cho các bước IDA và các
  bước 4–8.
* **venv stage 0** (`~/venvs/co2full_preproc`): chỉ dùng cho bước 3.

Các bước IDA tốn nhiều RAM, nên chạy qua `systemd-run --user -p MemoryMax=... -p MemorySwapMax=0`, ngoài cgroup
của VS Code. Các script IDA bỏ qua file đầu ra đã có.

```bash
export IDA_PATH=/path/to/idat64
PY=~/miniconda3/envs/co2full-public/bin/python
```

### Bước 0: đưa binary vào `DBs/`

```bash
$PY stage_rq56.py                                          # mọi tập
$PY stage_rq56.py --sets A_string_import C_string_import   # chỉ string_import
```

Script tạo symlink `DBs/RQ56_<set>/<a2ps|binutils>/<bin>` trỏ vào `Data_RQ5_RQ6/`. Symlink trỏ theo đường dẫn, nên
khi C được dựng lại thì không cần chạy lại bước này.

### Bước 1–2: IDB và dependency graph (context gốc)

Dùng `Experiment/scripts/rq56_ida_steps.py`. **Không chạy trực tiếp** `IDA_scripts/cli_idbs.py` hay
`IDA_scripts/IDA_DG/cli_DG.py`: hai script này dựng danh sách việc cần làm nhưng không bao giờ thực thi (gọi
`execute_by_multi_process`, vốn là generator, mà không lấy kết quả), nên không tạo ra file nào. `rq56_ida_steps.py`
dùng lại đúng hàm `export_idb` và `gen_dependency_graph` của hai script đó, và bỏ qua `.i64`/`.dg` đã có.

```bash
export IDA_PATH=/home/rl/ida-pro/extracted/opt/ida-pro/idat
systemd-run --user --collect --unit=rq56-idb -p MemoryMax=24G -p MemorySwapMax=0 -p WorkingDirectory=$PWD \
  -E IDA_PATH=$IDA_PATH $PY Experiment/scripts/rq56_ida_steps.py <S> [<S> ...] --jobs 8
journalctl --user -u rq56-idb -o cat | grep -E "^==|errors"     # xem tiến độ
```

Đầu ra: `IDBs/<S>/<proj>/<bin>.i64` và `DBs/<S>-DGs/<proj>/<bin>.dg`. Với 10 binary binutils/a2ps, mỗi tập mất
khoảng 1–2 phút (8 job, đỉnh khoảng 3,5 GB RAM).

**Khi một tập C được dựng lại** (như C `sub`/`all` ngày 2026-12-03), cất IDB, `.dg` và pseudocode cũ của tập đó rồi
chạy lại lệnh trên, vì script bỏ qua file đã có:

```bash
v=sub   # hoặc all
mv IDBs/RQ56_C_$v           IDBs/RQ56_C_${v}_old_<ngày>
mv DBs/RQ56_C_$v-DGs        DBs/RQ56_C_${v}-DGs_old_<ngày>
mv DBs/RQ56_C_$v-top_k_code DBs/RQ56_C_${v}-top_k_code_old_<ngày>
[ -d DBs/RQ56_C_${v}_s0-DGs ] && mv DBs/RQ56_C_${v}_s0-DGs DBs/RQ56_C_${v}_s0-DGs_old_<ngày>
```

Ngày 2026-12-04, bước này đã chạy cho `A`/`C` `string_import` (lần đầu; `.dg` của A và C giống hệt nhau, đúng vì binary giống hệt) và C `sub`/`all` (tạo lại) (bản cũ ở `*_old_20261203`). `.dg` mới có số node và
cạnh trùng bản cũ ở cả 20 binary: gỡ substitution chỉ đổi phép tính số học, không đổi lời gọi hàm hay tham chiếu chuỗi.

### Bước 3: bổ sung context stage 0 (chỉ C)

`.dg` có context bổ sung ghi ra thư mục `_s0-DGs` riêng; `.dg` gốc được giữ nguyên, vì `rq56_retrieval.py` so sánh
hai bản để đánh dấu truy vấn nào có context bị stage 0 thay đổi.

```bash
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
deactivate
```

`augment_dg.py` dùng IDA để tìm hàm nào tham chiếu tới từng anchor, rồi thêm node và cạnh tương ứng vào `.dg`.
File `--report` ghi lại số anchor được giữ, số node/cạnh thêm vào và lý do bỏ từng anchor. Mỗi binary mất dưới
1 giây; cả 50 binary C chạy trong khoảng 45 giây.

**Kết quả (2026-12-04),** tổng của 10 binary mỗi biến thể:

| Biến thể | Anchor | Được giữ | Node / cạnh thêm vào `.dg` | Lý do bỏ |
|---|---|---|---|---|
| `sub` | 102 | 0 | 0 / 0 | |
| `bcf` | 103 | 0 | 0 / 0 | |
| `fla` | 103 | 0 | 0 / 0 | `program_output` 72, `unattached` 31 |
| `all` | 105 | 0 | 0 / 0 | `program_output` 72, `unattached` 33 |
| `string_import` | 448 (436 chuỗi, 12 import) | **58** (48 chuỗi, 10 import), có ở cả 10 binary | 58 / 61 | `program_output` 263, `unattached` 69, `has_global_location` 33, `api_or_library_name` 20 |

* **OLLVM: không anchor nào được giữ.** Mọi chuỗi khôi phục được đều là chuỗi chương trình tự sinh lúc chạy, hoặc không
  có hàm nào dùng. `.dg` trong `RQ56_C_<v>_s0-DGs` của 4 biến thể OLLVM vì vậy trùng `.dg` gốc. Ở OLLVM, chênh lệch
  C − A chỉ đến từ binary đã được làm sạch.
* **`string_import`:** các anchor được giữ là chuỗi Tigress mã hoá trong `main()` (usage, mô tả tuỳ chọn, chuỗi
  `getopt` như `_hinps:tv`, `TMPDIR`) và import bị giấu: cả 10 binary đều lấy lại được API bị giấu của mình (`setlocale` ở 6 binary,
  `getopt_long` ở 2, `signal`, `getpid`). Tên API dạng chuỗi dùng cho `dlsym` bị bỏ (`api_or_library_name`), vì đã có
  node import tương ứng.

### Bước 4: pseudocode cho LLM — `Experiment/scripts/rq56_ida_code.py`

```bash
export IDA_PATH=/path/to/idat
$PY Experiment/scripts/rq56_ida_code.py --dry-run          # còn thiếu gì
# chạy ngoài cgroup của VS Code, có giới hạn RAM; có thể thêm tên tập (RQ56_B RQ56_A_fla ...) để chạy từng phần
systemd-run --user --collect --unit=rq56-code -p MemoryMax=16G -p MemorySwapMax=0 -p WorkingDirectory=$PWD \
  -E IDA_PATH=$IDA_PATH bash -c "$PY Experiment/scripts/rq56_ida_code.py --jobs 8 > Experiment/RQ5/data/step4_ida_code.log 2>&1"
# → DBs/<S>-top_k_code/<proj>/<bin>.json, cùng định dạng DBs/Binkit-1.0-normal-strip-top_k_code/
```

Không chạy thẳng `IDA_scripts/IDA_code/cli_code.py` (lý do ở mục 3). Script dùng lại `get_pseudo` của Co²FuLL, và:

* Hàm ném lỗi, làm IDA chết hai lần, hoặc chạy quá `--timeout` (900 giây) được ghi pseudocode rỗng và liệt kê trong
  `Experiment/RQ5/data/ida_code_skipped.csv`; các hàm còn lại vẫn chạy tiếp.
* IDA chạy trên bản copy tạm của `.i64` (`IDBs/.rq56_code_*`, tự xoá). Nếu script bị kill, xoá tay các thư mục này.
* Script dừng khi đĩa còn dưới 3 GB (`--min-free-gb`). Chạy lại cùng lệnh thì chỉ làm phần còn thiếu.
* Binary lớn của biến thể `all` chậm: `objcopy` bản A làm được 1.169/2.690 hàm sau khoảng 11 phút.

`rq56_idb_path2func_eas.json` liệt kê địa chỉ mọi hàm của 110 IDB (11 tập), đúng bằng các node hàm trong `.dg`.

Nếu chỉ cần pseudocode cho LLM, có thể thu gọn danh sách về các hàm có mặt trong Top-5 sau bước 6: mọi cặp
cần hỏi nằm trong `top5_<cond>.csv` (cột `bin_name_1, fva_1, bin_name_2, fva_2`). `rq56_llm.py --dry-run` liệt kê các
cặp còn thiếu pseudocode vào `llm_missing_code_<cond>.csv`.

### Bước 5: embedding HermesSim

Sinh embedding cho **mọi hàm** của mỗi tập theo repo [HermesSim](https://github.com/NSSL-SJTU/HermesSim), dùng mô
hình đã huấn luyện trên BinKit. Mỗi tập một file `.pkl` chứa `{"<bin>@0x<ea>": vector}`, cùng định dạng với
`DBs/Binkit-1.0-normal-strip-embedding/*.pkl`, đặt tại:

```
DBs/RQ56-embedding/RQ56_<S>_hermessim.pkl      # ví dụ RQ56_A_fla_hermessim.pkl, RQ56_B_hermessim.pkl
```

A và C có cùng tên file và cùng địa chỉ hàm, nên khoá của hai tập trùng nhau. Vì vậy **mỗi tập phải có file riêng**;
`rq56_retrieval.py` chỉ nạp file của tập truy vấn và của B.

### Bước 6: truy xuất Top-5 — `Experiment/scripts/rq56_retrieval.py`

```bash
$PY Experiment/scripts/rq56_retrieval.py --make-queries          # chỉ khi muốn chọn lại 50 truy vấn
$PY Experiment/scripts/rq56_retrieval.py                          # mọi điều kiện RQ5 đã đủ đầu vào
$PY Experiment/scripts/rq56_retrieval.py --conds A_fla C_fla
$PY Experiment/scripts/rq56_retrieval.py --score context          # khi chưa có embedding: chỉ context
```

Script làm theo `Experiment/scripts/rq4_table3.py` và gọi đúng code của Co²FuLL:

1. Với mỗi truy vấn, dựng cặp với mọi ứng viên trong B cùng chương trình, gắn nhãn theo tên.
2. Độ tương đồng context: `core.context.ContextGener` và `utils.model_sim_rank.get_context_sim_for_key`.
3. Độ tương đồng nội dung: `utils.model_sim_rank.calculate_model_sim_rank` (cosine của embedding).
4. Kết hợp `α · HermesSim + (1 − α) · context`, xếp hạng (`RANK_STRATEGY = average`), lấy Top-5.

`.dg` đọc từ:

| Điều kiện | `.dg` phía truy vấn | `.dg` phía ứng viên |
|---|---|---|
| `A_<variant>` | `DBs/RQ56_A_<variant>-DGs/` | `DBs/RQ56_B-DGs/` |
| `C_<variant>` | `DBs/RQ56_C_<variant>_s0-DGs/` | `DBs/RQ56_B-DGs/` |

Điều kiện nào thiếu thư mục `.dg` thì bị bỏ qua kèm thông báo. Tuỳ chọn khác: `--per-program`, `--seed`,
`--min-size`, `--model`, `--topk`, `--rq6`.

Đầu ra trong `Experiment/RQ5/data/`:

| File | Nội dung |
|---|---|
| `queries.csv` | 50 truy vấn: chương trình, tên hàm, kích thước, tên binary và địa chỉ trong B và từng biến thể |
| `pairs_<cond>.pkl.gz` | Mọi cặp kèm độ tương đồng (cache; xoá để tính lại). Thêm embedding sau thì chỉ tính thêm phần HermesSim |
| `ranks_<cond>.csv` | Hạng của hàm đúng cho mỗi truy vấn, theo từng cách chấm. Cột `query_ctx_changed` đánh dấu truy vấn có context bị stage 0 thay đổi |
| `top5_<cond>.csv` | Top-5, cùng cột với `DBs/xm-full_top5-250515.csv` (`bin_name_1, fva_1, func_name_1, bin_name_2, fva_2, func_name_2, db_type, label, *-sim`) |

### Bước 7: LLM xác minh — `Experiment/scripts/rq56_llm.py`

Cần Ollama đang chạy và có model `qwen2.5-coder-14b-8k`.

```bash
$PY Experiment/scripts/rq56_llm.py --dry-run                  # đếm số cặp sẽ hỏi, liệt kê cặp thiếu pseudocode
$PY Experiment/scripts/rq56_llm.py --conds A_fla --limit 1    # chạy thử 1 cặp
$PY Experiment/scripts/rq56_llm.py                            # mọi điều kiện đã có top5_<cond>.csv
$PY Experiment/scripts/rq56_llm.py --conds A_fla C_fla --n-jobs 2
```

Script gọi `llm_judgement.main` của Co²FuLL (không sửa file gốc), thêm mấy việc sau:

* **Nạp lại pseudocode.** `llm_judgement.FUNC_KEY2CODE` đọc cố định `DBs/Binkit-1.0-normal-strip-top_k_code/`.
  Script thay nội dung bằng `DBs/<tập truy vấn>-top_k_code/` và `DBs/RQ56_B-top_k_code/`. Vì A và C trùng khoá,
  mỗi điều kiện chỉ nạp pseudocode của **một** tập truy vấn.
* **Lưu riêng từng điều kiện:** `saved/Binkit-1.0-dataset/pairs/experiments/rq56/<cond>/<model>#1.0#0.0/few_shot-pseudo_code/`,
  mỗi cặp một file JSON.
* **Không hỏi lại cặp đã có.** `C_<v>` và `D_<v>` (RQ6) gửi cùng pseudocode cho cùng một cặp, nên cặp đã có câu
  trả lời ở điều kiện này được chép sang điều kiện kia. Chạy lại script thì chỉ hỏi các cặp chưa có kết quả.
* **Cặp thiếu pseudocode** được ghi vào `llm_missing_code_<cond>.csv` và bỏ qua.

Tuỳ chọn khác: `--model`, `--url` (mặc định `http://localhost:11434/v1`), `--prompt`, `--top-p`, `--temperature`.

### Bước 8: chỉ số — `Experiment/scripts/rq56_metrics.py`

```bash
$PY Experiment/scripts/rq56_metrics.py              # mọi điều kiện đã có ranks_<cond>.csv
$PY Experiment/scripts/rq56_metrics.py --tokens     # thêm số token của prompt (chậm hơn)
```

Script dùng lại `parse()` và `scores()` của `Experiment/scripts/compute_rq_metrics.py`. Cặp chưa có câu trả lời
LLM không được tính; cột `llm_answered` cho biết đã có bao nhiêu cặp.

| File | Nội dung |
|---|---|
| `metrics.csv` | Một dòng cho mỗi điều kiện, thêm dòng `<kind>_OLLVM` gộp 4 biến thể OLLVM |
| `metrics_delta.csv` | Mỗi biến thể: A, C và các cột `d(C-A)` |
| `stage0_diag.csv` | Những gì stage 0 làm với từng biến thể (từ `Data_RQ5_RQ6/summary*.csv`), và số dòng pseudocode (trung vị) của hàm truy vấn ở A so với C |

## 6. Chỉ số đo

Báo cáo **tách theo từng biến thể**, thêm một dòng gộp 4 biến thể OLLVM.

| Nhóm | Chỉ số (tên cột trong `metrics.csv`) |
|---|---|
| Truy xuất | `R@1`, `R@5`, `MRR` theo cách chấm chính; thêm `<cách chấm>_R@5`, ... cho HermesSim riêng và context riêng |
| LLM (trên cặp Top-5) | `llm_P`, `llm_R`, `llm_F2` (β = 2, chỉ tính câu trả lời có thẻ `<same_source>` hợp lệ); `llm_malformed`; `prompt_over_8k_pct` (Ollama tự cắt prompt dài mà không báo lỗi) |
| Toàn pipeline (như Bảng III) | `pipe_Nv` = số cặp LLM trả lời "yes" (sai định dạng tính là "no"); `pipe_P` = TP/Nv; `pipe_R` = TP/số truy vấn; `pipe_F2` |
| Chẩn đoán | `stage0_diag.csv`; `queries_ctx_changed` trong `metrics.csv`; báo cáo `augment/<variant>/*.json` của bước 3 |

Bảng chính: 5 biến thể × {A, C} × {R@5, F2 LLM, F2 toàn pipeline}, kèm cột Δ (C − A).

## 7. Lưu ý khi viết báo cáo

* **C được dựng bằng `--force`.** Nếu không ép, detect bỏ qua 9/10 binary `string_import` (chỉ nhận ra `fixnt`), nên
  kết quả `string_import` là giới hạn trên. Các biến thể OLLVM được detect 10/10.
* **Tigress chỉ tác động lên `main()`**, và mỗi binary chỉ có 1–2 API bị giấu. Hiệu ứng của bước 3 sẽ tập trung ở
  `main` và các hàm gần nó, nên báo cáo thêm kết quả riêng cho các truy vấn có context thay đổi (`query_ctx_changed`).
* **Stage 0 chưa gỡ hết obfuscate:** khoảng 15–18% số hàm flatten còn khối chưa gỡ được; bước gỡ substitution còn sót
  8–38% số lệnh thừa (xem mục "Giới hạn" trong [`preprocessing/DETAILS.md`](../../preprocessing/DETAILS.md)).
* **Compiler khác nhau:** clean là clang 4.0.0, OLLVM là O-LLVM 4.0.1, `string_import` là clang 23.1.5. Phần khác
  biệt này giống nhau giữa A và C nên không ảnh hưởng tới Δ. Tuy vậy, không nên so giá trị tuyệt đối của
  `string_import` với các biến thể OLLVM.
* **Context của OLLVM không bị obfuscate:** khi chỉ chấm bằng context, A_sub và A_fla cho cùng kết quả (R@5 = 70%).
  Phần chênh lệch C − A của OLLVM sẽ đến chủ yếu từ embedding và pseudocode.
* **Chỉ x86-64, `-O0`.**
* **Ứng viên là B, không phải D**, vì detect bỏ qua binary clean. RQ6 kiểm tra giả định này.
* Bài báo gốc không có RQ này; đây là phần mở rộng của nhóm.

## 8. Đầu ra (`Experiment/RQ5/data/`)

| File | Bước | Trạng thái |
|---|---|---|
| `rq56_idb_path2func_eas.json` | 4 | **Đã có** (110 IDB) |
| `ida_code_skipped.csv` | 4 | Chỉ có khi có hàm bị bỏ qua |
| `step4a_ida_code.log` | 4 | Log lần chạy trước |
| `augment/<variant>/<bin>.json` | 3 | **Đã có** (50 file, 2026-12-04) |
| `queries.csv` | 6 | **Đã có** (50 truy vấn, seed 2026) |
| `pairs_<cond>.pkl.gz`, `ranks_<cond>.csv`, `top5_<cond>.csv` | 6 | Chưa có |
| `llm_missing_code_<cond>.csv` | 7 | Chỉ có khi thiếu pseudocode |
| `metrics.csv`, `metrics_delta.csv`, `stage0_diag.csv` | 8 | Chưa có |
| `../RQ5_report.md` | — | Báo cáo, viết sau khi có số liệu |
