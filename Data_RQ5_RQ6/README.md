# Dữ liệu cho RQ5 và RQ6

Các tập binary dùng cho hai thí nghiệm mở rộng. Thiết kế thí nghiệm, luồng chạy và chỉ số đo xem ở
[`Experiment/RQ5/README.md`](../Experiment/RQ5/README.md) và [`Experiment/RQ6/README.md`](../Experiment/RQ6/README.md).

| Tập | Nội dung | Dùng cho |
|---|---|---|
| **A** | Binary obfuscate, đã strip. 5 biến thể: `sub`, `bcf`, `fla`, `all` (OLLVM), `string_import` (Tigress) | RQ5 base |
| **B** | Binary clean, đã strip | RQ6 base; tập ứng viên của RQ5 |
| **C** | A sau stage 0 (`--force`) | RQ5 so sánh |
| **D** | B sau stage 0 (`--force`) | RQ6 so sánh |

**Chưa có pseudocode.** Nhóm dùng IDA Pro để xuất pseudocode, embedding và context cho các tập này (xem
trạng thái trong [`Experiment/RQ5/README.md`](../Experiment/RQ5/README.md)).

**Lịch sử dựng:**

| Ngày | Việc | Tập bị ảnh hưởng |
|---|---|---|
| 2026-11-27 | Dựng A–D bằng pipeline cũ (FLOSS bật, giới hạn 600 giây) | A, B, C, D |
| 2026-12-01 | Dựng lại C (OLLVM) bằng pipeline mới. **Byte của binary C không đổi**, chỉ các file trong `C/<variant>/stage0/` thay đổi | C `sub/bcf/fla/all` |
| 2026-12-01 | Thêm biến thể `string_import` | A, C `string_import` |
| 2026-12-02 | Dựng lại D bằng pipeline mới (commit `67a2d39`). D vẫn giống hệt B từng byte | D |
| 2026-12-03 | Thêm bước gỡ instruction substitution (`preprocessing/sub_simplify.py`) vào stage 0. **C `sub` và C `all` chưa được dựng lại với bước này** (xem mục 6) | — |

## 1. Nguồn gốc

**10 chương trình:** a2ps-4.14 (`a2ps`, `fixnt`); binutils-2.30 (`addr2line`, `ar`, `as`, `c++filt`,
`elfedit`, `gprof`, `nm`, `objcopy`). Tất cả là x86-64, `-O0`.

| Biến thể | Nguồn | Obfuscate | Compiler | Tên file |
|---|---|---|---|---|
| clean (B) | `Data_advance/selected_10_O0/clean/`, BinKit Normal dataset | — | clang 4.0.0 | `<pkg>_clang-4.0_x86_64_O0_<prog>.elf.strip` |
| `sub`, `bcf`, `fla`, `all` | `Data_advance/selected_10_O0/<variant>/`, BinKit Obfus dataset | Obfuscator-LLVM 4.0.1 | O-LLVM 4.0.1 | `<pkg>_clang-obfus-<variant>_x86_64_O0_<prog>.elf.strip` |
| `string_import` | `Data_advance/string_import/combined/`, nhóm tự build | Tigress: giấu import sau `dlopen`/`dlsym`, mã hoá chuỗi (`EncodeStrings`) | clang 23.1.5 | `<pkg>_clang-obfus-strimp_x86_64_O0_<prog>.elf.strip` |

* Binary nguồn còn symbol (binary BinKit còn cả DWARF). Strip bằng `strip --strip-all`, giống bối cảnh
  BinKit `*-strip` mà Co²FuLL dùng. Tên file theo quy ước BinKit/Co²FuLL.
* **Tigress chỉ tác động lên `main()`.** Chuỗi literal trong `main()` (chuỗi `getopt`, mô tả tuỳ chọn, chuỗi
  version/usage) được mã hoá và giải mã lúc chạy. Một lời gọi ra ngoài được ảo hoá và phân giải bằng
  `dlsym` lúc khởi động. Các hàm khác giữ nguyên.
* Tigress thêm vài hàm và biến riêng, như `_3_stringEncoder` và `*_i$nit`. Ngoài các tên đó, tên hàm của
  `string_import` gần như trùng hết với B: ví dụ `nm` có 2.010/2.015 tên của B, `as` có 2.759/2.764.
  `string_import` không có bản clean riêng, nên **tập ứng viên của nó cũng là B**.

## 2. Cấu trúc thư mục

```
Data_RQ5_RQ6/
├── A/{sub,bcf,fla,all,string_import}/<bin>.elf.strip     # 50 binary obfuscate
├── B/<bin>.elf.strip                                     # 10 binary clean
├── C/{sub,bcf,fla,all,string_import}/<bin>.elf.strip     # A sau stage 0, CÙNG TÊN FILE với A
│   └── <variant>/stage0/<bin>/
│       ├── stage0_report.json        # detect, unpack, chuỗi/import, kết quả gỡ CFF/BCF từng hàm
│       ├── recovered_anchors.json    # import + chuỗi khôi phục, kèm nơi dùng → đầu vào của augment_dg.py
│       ├── recovered_imports.json    # {"0x<addr>": "<api>"}
│       ├── recovered_strings.json    # chuỗi Qiling thu được lúc chạy (+ FLOSS nếu bật)
│       └── log.txt
├── D/<bin>.elf.strip  +  D/stage0/<bin>/...              # B sau stage 0, cùng cấu trúc với C
├── ground_truth/{clean,sub,bcf,fla,all,string_import}/<bin>.json   # {"0x<addr>": {"name", "size"}}
├── summary.csv                       # một dòng cho mỗi binary C/D của OLLVM + clean
├── summary_string_import.csv         # một dòng cho mỗi binary C/string_import
├── build_sets.py                     # dựng A–D (OLLVM + clean)
├── build_string_import.py            # thêm biến thể string_import vào A và C
└── build.log, build_part1.log        # log các lần chạy
```

* **Địa chỉ hàm không đổi giữa A↔C và B↔D.** Stage 0 patch binary tại chỗ. Không có binary nào bị pack,
  nên không có bước unpack làm dời địa chỉ. Vì vậy `ground_truth/<variant>/` dùng chung cho cả A và C,
  `ground_truth/clean/` dùng chung cho cả B và D.
* Ground truth lấy từ bảng symbol của binary **chưa strip**: mọi `STT_FUNC` có địa chỉ.
* Dung lượng: A 154 MB, B 13 MB, C 165 MB, D 13 MB, ground truth 6,8 MB; tổng khoảng 352 MB.

## 3. Stage 0 đã làm gì với C và D

`build_sets.py` và `build_string_import.py` chạy `run_stage0(..., force=True, skip_ghidra=True)` rồi
`unflatten_binary(...)`:

| Bước | Việc | Ảnh hưởng tới file `.elf.strip` của C/D |
|---|---|---|
| 0.1 | Detect (entropy, import, mật độ chuỗi, mẫu CFF, mẫu BCF, chữ ký packer) | Không. Kết quả ghi ở `detection` trong báo cáo; `--force` ép chạy tiếp dù detect nói clean |
| 0.2a | Unpack (UPX → Qiling) | Không: không binary nào bị pack (`unpack = none`) |
| 0.2b | Khôi phục import và chuỗi (Qiling; FLOSS nếu bật) | Không. Chỉ ghi `recovered_*.json`, dùng để bổ sung context bằng `preprocessing/augment_dg.py` |
| 0.2c | Gỡ CFF (patch nhảy thẳng tới khối thật) + **patch lệnh đọc biến opaque BCF thành hằng 0** + (từ 2026-12-03) **viết lại instruction substitution về phép toán gốc**, chỉ khi detect thấy `sub_pattern` | **Có**: đây là phần làm binary sạch, để IDA (hay decompiler bất kỳ) tự rút gọn |

Không chạy Ghidra, và không xuất pseudocode.

**Cấu hình bước 0.2b của bản hiện tại:**

| Tập | FLOSS | Số lần chạy Qiling |
|---|---|---|
| C `sub/bcf/fla/all` (2026-12-01) | Tắt (mặc định mới, cờ `--floss`) | 1 lần, không tham số |
| C `string_import` (2026-12-01) | Tắt | 4 lần: không tham số, `--help`, `--version`, một lần có stdin (`RUNS` trong `build_string_import.py`) |
| D (2026-12-02) | Tắt | 1 lần, không tham số |

## 4. Số liệu

Tổng hợp từ `summary.csv` và `summary_string_import.csv` (mỗi dòng 10 binary):

| Biến thể | Detect là obfuscate (khi chưa ép) | Tín hiệu | Hàm flatten tìm thấy | Gỡ hoàn toàn | Biến opaque | Lệnh đọc opaque đã patch | Binary bị đổi byte | Thời gian/binary (min / trung vị / max) |
|---|---|---|---|---|---|---|---|---|
| clean (→ D) | **0/10** | — | 0 | — | 0 | 0 | **0/10** | 0,4 / 30 / 47 s |
| sub | **0/10** | — | 0 | — | 0 | 0 | **0/10** | 0,4 / 31 / 48 s |
| bcf | 10/10 | `bcf_pattern` 10, `low_strings` 9 | 0 | — | 8.242 | 432.128 | 10/10 | 0,8 / 88 / 122 s |
| fla | 10/10 | `cff_pattern` 10, `low_strings` 9 | 12.985 | 11.087 (85,4%) | 0 | 0 | 10/10 | 1,2 / 147 / 206 s |
| all | 10/10 | `cff_pattern` 10, `bcf_pattern` 10, `low_strings` 9 | 14.425 | 11.882 (82,4%) | 8.272 | 441.100 | 10/10 | 4 / 550 / 747 s |
| string_import | **1/10** | `low_strings` 1 (`fixnt`) | 0 | — | 0 | 0 | **0/10** | 1 / 26 / 42 s |

Cột "Detect" là kết quả lúc dựng (chưa có tín hiệu `sub_pattern`). Với detect hiện tại, `sub` và `all` đều
10/10 nhờ `sub_pattern` (số cặp cộng/trừ hằng ngẫu nhiên mỗi binary: `sub` 22–3.469, `all` 214–29.278), còn clean,
`bcf`, `fla`, `string_import` đều 0 cặp.

**Import và chuỗi khôi phục** (tổng của 10 binary):

| Biến thể | Import khôi phục | Chuỗi khôi phục (`recovered_strings`) | Trong đó chỉ thấy lúc chạy | Anchor trong `recovered_anchors.json` |
|---|---|---|---|---|
| clean (D) | 0 | 59 | 38 | 104 chuỗi |
| sub | 0 | 57 | 36 | 102 chuỗi |
| bcf, fla, all | 0 | 58 mỗi biến thể | 37 | 103 chuỗi mỗi biến thể |
| string_import | 10 (1 mỗi binary) | 302 | 263 | 436 chuỗi + 12 import |

* Import của `string_import`: `setlocale` (6 binary), `getopt_long` (2), `signal` (`a2ps`), `getpid`
  (`fixnt`). 10 anchor import đến từ hook `dlsym`. 2 anchor khác là `call_target` (cũng `getopt_long`), được
  adapter gộp với anchor `dlsym` cùng tên.
* Phần lớn chuỗi của các tập OLLVM do chương trình sinh ra lúc chạy, không phải chuỗi bị giấu. Ví dụ ở
  `fla`, 72/103 anchor bị stage 0 đánh dấu `generated`:
  * 30 `argv_env`: đường dẫn chính binary, biến môi trường;
  * 29 `piece`: mảnh của các đường dẫn đó;
  * 8 `composed` và 5 `formatted`.

  Các chuỗi còn lại chủ yếu là đường dẫn cấu hình (`/home/.a2ps`, `level1.ppd`) và bảng ký tự
  (`0123456789`, `abc…z`). `augment_dg.py` loại các anchor `generated` và anchor không có hàm nào dùng. Chạy thử trên C `fla`: `fixnt` có 0 anchor, còn anchor duy nhất của `elfedit` bị loại (`unattached`).
  Tác dụng chính của context bổ sung sẽ nằm ở `string_import`.

**Rút ra được ngay (chưa cần IDA):**

* **RQ6, phần 1 và 2a:** detect **không nhận nhầm** binary clean nào (0/10). Khi ép chạy, stage 0 **không
  đổi một byte nào** của 10 binary clean (`cmp B/x D/x` đều giống nhau). Vậy embedding, pseudocode và
  context từ IDA của D trùng hoàn toàn với B. Chỉ còn khác ở context, và chỉ khi nhóm bổ sung context stage 0.
* **`sub` (bản C hiện tại) không được phát hiện và không được xử lý:** lúc dựng, 0/10 bị detect, và C/sub giống hệt
  A/sub từng byte. Từ 2026-12-03 stage 0 đã có tín hiệu `sub_pattern` và bước gỡ instruction substitution; dựng lại
  C/sub và C/all theo mục 6 để dùng bước này.
* **`string_import` gần như không được detect** (1/10). C/string_import giống hệt A/string_import từng byte,
  vì không có gì để patch. Lợi ích chỉ đến từ import và chuỗi khôi phục, và chỉ có khi chạy với `--force`.
* Khoảng 15–18% số hàm flatten còn ít nhất một khối chưa gỡ được (`unresolved_blocks` trong báo cáo):
  các hàm này chỉ được làm sạch một phần.
* OLLVM không giấu import, nên `recovered_apis = 0` ở cả 40 binary OLLVM. `string_import` là tập duy nhất
  dùng tới phần khôi phục import của stage 0.

## 5. Lưu ý về chuỗi khôi phục

* **FLOSS tắt ở bản hiện tại của C.** Từ pipeline mới, FLOSS là tuỳ chọn (cờ `--floss` / `use_floss=True`).
  Ở bản cũ, FLOSS hết thời gian 600 giây ở phần lớn binary lớn: số binary có 0 chuỗi FLOSS là clean 8/10,
  sub 9/10, bcf 10/10, fla 0/10, all 2/10. FLOSS còn cần tới 6 GB RAM mỗi tiến trình (`FLOSS_MAX_MEM_GB`).
  Không có giới hạn này, một lần chạy FLOSS đã lên 54 GB và làm sập cả phiên desktop.
* Chuỗi bây giờ chỉ đến từ Qiling, nên **chỉ chuỗi trên đường chạy thực tế** mới được khôi phục. Chạy thêm
  lần với tham số khác (A4, tham số `runs` của `stage0_job`) sẽ đi qua nhiều code hơn và thu thêm chuỗi. Đó
  là cách `string_import` được dựng.
* D đã được dựng lại cùng cấu hình với C OLLVM (FLOSS tắt, một lần chạy).

## 6. Dựng lại

```bash
source ~/venvs/co2full_preproc/bin/activate
# chạy trong một systemd unit có MemoryMax để một tiến trình ngốn RAM không kéo sập cả phiên desktop
systemd-run --user --collect --unit=rq56-build -p MemoryMax=36G -p WorkingDirectory=$PWD \
  bash -c 'source ~/venvs/co2full_preproc/bin/activate; python Data_RQ5_RQ6/build_sets.py --jobs 4 > Data_RQ5_RQ6/build.log 2>&1'

# biến thể string_import (A + C + ground truth)
python Data_RQ5_RQ6/build_string_import.py --list          # xem tên file sẽ tạo
python Data_RQ5_RQ6/build_string_import.py --jobs 6        # --only addr2line,nm để chạy một phần
```

* Hai script bỏ qua các binary đã có `stage0_report.json`. Muốn làm lại một binary thì xoá (hoặc cất) thư mục
  `stage0/<bin>/` của nó.
* **Dựng lại C `sub` và C `all` với bước gỡ instruction substitution:** cất `C/sub/stage0` và `C/all/stage0`
  (ví dụ `mv C/sub/stage0 C/sub/stage0_old_20261201`), rồi chạy lại `build_sets.py`. Chỉ hai tập này bị chạy lại.
  `summary.csv` có thêm cột `sub_rewrites` và `sub_insns_saved`. Sau đó binary C/sub **khác** A/sub, nên phải tạo lại
  IDB, `.dg` và pseudocode của `RQ56_C_sub` và `RQ56_C_all`. Bước này tốn thêm vài phút mỗi binary binutils (xem
  `preprocessing/README.md`).
* `build_sets.py` viết lại `summary.csv`; `build_string_import.py` viết lại `summary_string_import.csv`.
* Với pipeline mới (FLOSS tắt), C mất từ vài giây tới khoảng 12 phút mỗi binary: bản `all` của các binary
  binutils lớn là lâu nhất. `string_import` mất dưới 1 phút mỗi binary.
