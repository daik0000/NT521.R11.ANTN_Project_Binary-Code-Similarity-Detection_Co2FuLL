# Dữ liệu cho RQ5 và RQ6

Thư mục này chứa các tập binary **đã qua stage 0**, sẵn sàng đưa vào pipeline Co²FuLL cũ. Stage 0 đã chạy xong;
không cần chạy lại để làm thí nghiệm. Cách dùng dữ liệu để chạy thí nghiệm xem ở
[`Experiment/RQ5/README.md`](../Experiment/RQ5/README.md) và [`Experiment/RQ6/README.md`](../Experiment/RQ6/README.md).

| Tập | Nội dung | Vai trò |
|---|---|---|
| **A** | Binary obfuscate, đã strip. 5 biến thể: `sub`, `bcf`, `fla`, `all` (OLLVM), `string_import` (Tigress) | RQ5: truy vấn, điều kiện base |
| **B** | Binary clean, đã strip | RQ5: tập ứng viên. RQ6: base |
| **C** | A sau stage 0 (`--force`) | RQ5: truy vấn, điều kiện so sánh |
| **D** | B sau stage 0 (`--force`) | RQ6: so sánh |

## 1. Nguồn gốc

10 chương trình, x86-64, `-O0`: a2ps-4.14 (`a2ps`, `fixnt`) và binutils-2.30 (`addr2line`, `ar`, `as`, `c++filt`,
`elfedit`, `gprof`, `nm`, `objcopy`).

| Biến thể | Nguồn | Obfuscate | Compiler | Tên file |
|---|---|---|---|---|
| clean (B) | `Data_advance/selected_10_O0/clean/`, BinKit Normal | — | clang 4.0.0 | `<pkg>_clang-4.0_x86_64_O0_<prog>.elf.strip` |
| `sub`, `bcf`, `fla`, `all` | `Data_advance/selected_10_O0/<variant>/`, BinKit Obfus | Obfuscator-LLVM 4.0.1 | O-LLVM 4.0.1 | `<pkg>_clang-obfus-<variant>_x86_64_O0_<prog>.elf.strip` |
| `string_import` | `Data_advance/string_import/combined/`, nhóm tự build | Tigress: giấu import sau `dlopen`/`dlsym`, mã hoá chuỗi (`EncodeStrings`), chỉ trong `main()` | clang 23.1.5 | `<pkg>_clang-obfus-strimp_x86_64_O0_<prog>.elf.strip` |

* Binary được strip bằng `strip --strip-all`, giống bối cảnh BinKit `*-strip` mà Co²FuLL dùng.
* `string_import` không có bản clean riêng; tên hàm của nó gần như trùng hết với B (ví dụ `nm`: 2.010/2.015 tên),
  nên tập ứng viên của nó cũng là B.

## 2. Cấu trúc thư mục

```
Data_RQ5_RQ6/
├── A/{sub,bcf,fla,all,string_import}/<bin>.elf.strip     # 50 binary obfuscate
├── B/<bin>.elf.strip                                     # 10 binary clean
├── C/{sub,bcf,fla,all,string_import}/<bin>.elf.strip     # A sau stage 0, CÙNG TÊN FILE với A
│   └── <variant>/stage0/<bin>/
│       ├── stage0_report.json        # detect, chuỗi/import, kết quả gỡ CFF/BCF/substitution
│       ├── recovered_anchors.json    # import + chuỗi khôi phục, kèm nơi dùng → đầu vào của augment_dg.py
│       ├── recovered_imports.json, recovered_strings.json
│       └── log.txt
├── D/<bin>.elf.strip  +  D/stage0/<bin>/...              # B sau stage 0, cùng cấu trúc với C
├── ground_truth/{clean,sub,bcf,fla,all,string_import}/<bin>.json   # {"0x<addr>": {"name", "size"}}
├── summary.csv                       # một dòng cho mỗi binary C (OLLVM) và D
├── summary_string_import.csv         # một dòng cho mỗi binary C/string_import
├── build_sets.py, build_string_import.py                 # script dựng (đã chạy)
└── build.log, build_part1.log
```

* **Địa chỉ hàm không đổi giữa A và C, giữa B và D.** Stage 0 patch binary tại chỗ. Vì vậy
  `ground_truth/<variant>/` dùng chung cho A và C, `ground_truth/clean/` dùng chung cho B và D.
* Ground truth lấy từ bảng symbol của binary **chưa strip**: mọi `STT_FUNC` có địa chỉ.
* `C/{sub,all}/stage0_old_20261203/` là bản C cũ (trước bước gỡ substitution), giữ lại để đối chiếu.
  Không dùng cho thí nghiệm và không cần commit.

## 3. Đưa dữ liệu vào pipeline Co²FuLL

Co²FuLL đọc binary từ `DBs/<tập>/<proj>/<bin>`. Script `stage_rq56.py` ở thư mục gốc tạo symlink:

```bash
python stage_rq56.py                       # mọi tập
python stage_rq56.py --sets C_sub C_all    # một số tập
```

| Thư mục `Data_RQ5_RQ6/` | Tên tập trong `DBs/`, `IDBs/` |
|---|---|
| `A/<variant>/` | `RQ56_A_<variant>` |
| `C/<variant>/` | `RQ56_C_<variant>` |
| `B/` | `RQ56_B` |
| `D/` | Không cần: D giống hệt B, dùng lại `RQ56_B` |

Từ đó, mỗi tập đi qua các bước Co²FuLL (IDB → `.dg` → pseudocode → embedding → truy xuất → LLM), xem mục 5 của
[`Experiment/RQ5/README.md`](../Experiment/RQ5/README.md). Riêng C và D có thêm bước bổ sung context từ
`recovered_anchors.json`.

**Khi một tập C được dựng lại** (ví dụ C `sub`/`all` ngày 2026-12-03): symlink vẫn đúng, nhưng IDB, `.dg` và
pseudocode của tập đó trong `IDBs/` và `DBs/` đã cũ và phải tạo lại. Lệnh ở mục 5, bước 1–2 của
[`Experiment/RQ5/README.md`](../Experiment/RQ5/README.md).

**Tình trạng trong pipeline (2026-12-04).** Mọi tập đã có IDB, `.dg` (bước 1–2) và `.dg` có context stage 0 của C
(bước 3, `DBs/RQ56_C_<variant>_s0-DGs/`). IDB, `.dg` và pseudocode cũ của C `sub`/`all` được giữ ở các thư mục
`*_old_20261203` để đối chiếu, không dùng cho thí nghiệm. Còn thiếu: pseudocode (bước 4, nhiều tập chưa đủ, kể cả B),
và embedding HermesSim (bước 5). Context của D cho RQ6 (`DBs/RQ56_D_s0-DGs/`) đã có: giữ 0/104 anchor, trùng `.dg` của B. Chi tiết và thứ tự việc còn lại ở mục 3
của [`Experiment/RQ5/README.md`](../Experiment/RQ5/README.md) và mục 3 của
[`Experiment/RQ6/README.md`](../Experiment/RQ6/README.md).

## 4. Stage 0 đã làm gì với C và D

`build_sets.py` và `build_string_import.py` chạy `run_stage0(..., force=True, skip_ghidra=True)` rồi
`unflatten_binary(...)`. FLOSS tắt. Qiling chạy một lần cho C OLLVM và D; chạy 4 lần cho C `string_import`
(không tham số, `--help`, `--version`, có stdin).

| Biến thể | Detect (khi chưa ép) | Binary C so với A | Context khôi phục (`recovered_anchors.json`, cả 10 binary) | Thời gian/binary (min / trung vị / max) |
|---|---|---|---|---|
| `sub` | 10/10 (`sub_pattern`) | 141.224 mẫu substitution được viết lại, bớt 363.345 lệnh | 102 chuỗi | 2 / 477 / 545 s |
| `bcf` | 10/10 (`bcf_pattern`) | 432.128 lệnh đọc 8.242 biến opaque được đổi thành hằng 0 | 103 chuỗi | 0,8 / 88 / 122 s |
| `fla` | 10/10 (`cff_pattern`) | 12.985 hàm flatten, 11.087 (85,4%) gỡ hết | 103 chuỗi | 1,2 / 147 / 206 s |
| `all` | 10/10 (`cff`, `bcf`, `sub_pattern`) | 14.425 hàm flatten, 11.882 (82,4%) gỡ hết; 441.100 lệnh đọc opaque được patch; 153.370 mẫu substitution được viết lại, bớt 1.013.139 lệnh | 105 chuỗi | 13 / 1.994 / 2.594 s |
| `string_import` | 1/10 (`low_strings`, chỉ `fixnt`) | **Giống hệt A**: không có gì để patch | 436 chuỗi, 12 import (`setlocale`, `getopt_long`, `signal`, `getpid`) | 1 / 26 / 42 s |
| clean (→ D) | **0/10** | **D giống hệt B** từng byte | 104 chuỗi | 0,4 / 30 / 47 s |

* Với các biến thể OLLVM, phần lớn chuỗi khôi phục là chuỗi chương trình tự sinh lúc chạy (đường dẫn, biến môi
  trường và mảnh của chúng), bị đánh dấu `generated` và bị `augment_dg.py` loại. Context bổ sung có ý nghĩa chủ
  yếu ở `string_import`.
* OLLVM không giấu import, nên không binary OLLVM nào có import khôi phục.
* Gỡ chưa hết: khoảng 15–18% hàm flatten còn khối chưa gỡ; bước gỡ substitution còn sót 8–38% số lệnh thừa (xem
  "Giới hạn" trong [`preprocessing/DETAILS.md`](../preprocessing/DETAILS.md)).

## 5. Lịch sử dựng

| Ngày | Việc | Tập |
|---|---|---|
| 2026-11-27 | Dựng A–D lần đầu (FLOSS bật) | A, B, C, D |
| 2026-12-01 | Dựng lại C OLLVM (FLOSS tắt). Byte của binary không đổi | C `sub/bcf/fla/all` |
| 2026-12-01 | Thêm biến thể `string_import` | A, C `string_import` |
| 2026-12-02 | Dựng lại D (FLOSS tắt). D vẫn giống hệt B | D |
| 2026-12-03 | Dựng lại với bước gỡ instruction substitution. **Cả 20 binary đổi byte** | C `sub`, C `all` |
| 2026-12-04 | Không đổi dữ liệu. Tạo lại IDB và `.dg` cho C `sub`/`all` và tạo mới cho `string_import`, rồi bổ sung context stage 0 cho C và D | C, D (trong `IDBs/`, `DBs/`) |

## 6. Dựng lại (chỉ khi stage 0 thay đổi)

```bash
# chạy ngoài cgroup của VS Code, có giới hạn RAM (mỗi job tới ~2,5 GB)
systemd-run --user --collect --unit=rq56-build -p MemoryMax=24G -p MemorySwapMax=0 -p WorkingDirectory=$PWD \
  bash -c 'source ~/venvs/co2full_preproc/bin/activate; python Data_RQ5_RQ6/build_sets.py --jobs 8 > Data_RQ5_RQ6/build.log 2>&1'
python Data_RQ5_RQ6/build_string_import.py --jobs 6        # biến thể string_import
```

* Hai script bỏ qua binary đã có `stage0/<bin>/stage0_report.json`. Muốn làm lại một tập, cất thư mục `stage0/`
  của tập đó (ví dụ `mv C/sub/stage0 C/sub/stage0_old_<ngày>`) rồi chạy lại.
* `build_sets.py` viết lại `summary.csv`; `build_string_import.py` viết lại `summary_string_import.csv`.
* Sau khi dựng lại, tạo lại IDB, `.dg` và pseudocode của tập đó (mục 3).
