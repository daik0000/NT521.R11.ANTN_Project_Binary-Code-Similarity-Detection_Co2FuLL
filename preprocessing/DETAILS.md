# Stage 0: tài liệu chi tiết

> Muốn hiểu luồng pipeline, đọc [README.md](README.md) trước. File này ghi cách cài đặt, mọi tuỳ chọn, thuật toán,
> số liệu đo và giới hạn.

Hiện thực của `../preprocessing_pipeline_design.md`. Không sửa file nào của Co2FuLL gốc.

```
detect.py            0.1  Obfuscation signal check (entropy, imports, strings, CFF, BCF, sub, packer)
packer_id.py         0.1  Packer identification: Detect It Easy, built-in markers
cff/                 0.2c  Flattening removal: engine, resolver, patcher, one recognizer per file in signatures/
opaque/              0.1, 0.2c  Opaque predicates: engine.py, expr.py, one file per family in signatures/
stage0_handlers.py   0.1→0.2  Finding → handler table (which unpacker / deobfuscator runs, and why)
unpack.py            0.2a UPX -d  →  fallback Qiling OEP + memory dump
recover_imports.py   0.2b FLOSS + Qiling run-time string scan, dlsym/GetProcAddress hooks
cff_unflatten.py     0.2c pre-pass: gỡ OLLVM control-flow flattening, tìm biến opaque của BCF
sub_simplify.py      0.2c pre-pass: viết lại OLLVM instruction substitution về phép toán gốc
deobfuscate_cfg.py   0.2c Ghidra headless wrapper
run_pipeline.py      entry point (CLI)
augment_dg.py        §6.1 (mốc 2) thêm import/string khôi phục được vào đồ thị .dg của Co2FuLL
evaluate_context.py  context Co2FuLL trước/sau so với bản clean cùng mã nguồn (recall, nhiễu)
inject_context.py    (cũ, không còn dùng) merge danh sách phẳng vào một dict features
inject_pseudocode.py §6.2 ưu tiên pseudocode đã deobfuscate cho LLM
evaluate.py          tự điền bảng tiêu chí §8.3
config.py            đường dẫn Ghidra/rootfs, ngưỡng detection
ghidra_scripts/deobfuscate_headless.py   Jython: BCF read-only, label import, export pseudocode
qiling_scripts/dump_unpacked.py          OEP detection + dump
qiling_scripts/hook_imports.py           hook dlopen/dlsym, LoadLibrary/GetProcAddress
ida_scripts/anchor_facts.py              IDAPython: xref/fixup/tên cho từng anchor (cho augment_dg.py)
tests/                                   pytest + mẫu C + script build mẫu OLLVM
```

## Cài đặt (Ubuntu/WSL)

```bash
bash setup.sh                       # apt + venv Python 3.11 + Ghidra 11.4.3 + Qiling rootfs
source ~/venvs/co2full_preproc/bin/activate
bash tests/build_samples.sh         # build mẫu test bằng Docker image icyguider/ollvm
```

Ghi chú môi trường:
* **Python 3.11** — `qiling`/`flare-floss` pin `pillow` cũ, không build được trên 3.13+.
* **JDK 21** — Ghidra 11.2+ yêu cầu Java 21 (bản thiết kế ghi 17).
* **Rootfs glibc 2.36** — rootfs gốc của Qiling dùng glibc cũ, không load được binary cần
  `GLIBC_2.34+` (crash ngay trong ld.so). `setup.sh` tạo `qiling_rootfs/x8664_linux_glibc236`
  từ `debian:12-slim`; `config.default_rootfs()` tự ưu tiên rootfs này.
* **`ld.so` và `libc.so.6` trong rootfs phải cùng một bản glibc.** Lệch phiên bản (vd. `ld.so`
  2.43 của host + `libc` 2.36) làm các test Qiling fail với `*** stack smashing detected ***`
  ngay trong `dlopen`: ID tunable của hai bản khác nhau nên `__tunable_get_val` ghi đè stack canary.
  Kiểm tra: `strings qiling_rootfs/x8664_linux_glibc236/lib64/ld-linux-x86-64.so.2 | grep 'release version'`.

* **FLOSS là tuỳ chọn, MẶC ĐỊNH TẮT (opt-in).** Giải mã chuỗi tĩnh của FLOSS là **nguồn bổ sung** cho
  các lần chạy Qiling (0.2b), không bắt buộc. Pipeline bỏ qua nó trừ khi bật rõ ràng:
  CLI `run_pipeline.py --floss`, hoặc lập trình `run_stage0(..., use_floss=True)`. Khi tắt, FLOSS không
  được gọi và không tốn gì.

  **Nếu bật thì phải cài và chịu thêm chi phí sau:**
  - **Cài:** `pip install flare-floss` (kéo theo `vivisect` + deps) — **~200–300 MB** trong venv. Một lần.
  - **RAM:** FLOSS rất ngốn RAM. Trên BinKit binutils `-O0` (OLLVM) một lần chạy từng lên **54 GB** và bị
    kernel OOM-kill (kéo sập cả phiên desktop/VS Code). Nay bị chặn ở `FLOSS_MAX_MEM_GB` (mặc định **6 GB**)
    và `FLOSS_TIMEOUT` (mặc định **600 s**) mỗi binary; vượt thì bỏ chuỗi FLOSS, vẫn giữ chuỗi Qiling.
    Chạy song song N worker → đỉnh ~`N×6 GB` RAM.
  - **Thời gian (đo thật):** trên toàn bộ RQ56 (50 binary, §8.3) FLOSS tốn **~5,7 giờ** — 21 lần hết giờ
    (600 s), 5 lần lỗi vượt RAM; tức **~2–10 phút/binary**, gấp **~5–25 lần** phần Qiling (~26 s/binary).
    `FLOSS_CACHE_DIR` cache kết quả `ok` nên chạy lại cùng file gần như miễn phí.
  - Khi chạy hàng loạt có bật FLOSS, nên bọc trong systemd unit có `MemoryMax`, ví dụ
    `systemd-run --user --collect -p MemoryMax=36G bash -c '...'`.

  **Đáng bật khi nào:** dữ liệu mã hoá chuỗi theo kiểu các lần chạy Qiling không chạm tới được. Với dữ liệu
  RQ5/RQ6 hiện tại (OLLVM không mã hoá chuỗi; Tigress giải mã lúc khởi động — Qiling multi-run đã bắt được)
  FLOSS gần như không thêm gì, nên để tắt.

### Cài đặt không có sudo / Docker

`setup.sh` cần `apt` (sudo) và Docker (để lấy rootfs). Trên máy không có hai thứ này, làm thủ công:

1. **Venv:** `python3.11 -m venv ~/venvs/co2full_preproc && ~/venvs/co2full_preproc/bin/pip install -r requirements.txt`
   (Python 3.11 từ pyenv cũng được). `unicorn` 2.1.4 + `qiling` 1.4.6 chạy tốt.
2. **JDK 21:** giải nén bản tarball (vd. Temurin `jdk-21*_linux_x64`) vào `tools/`, rồi thêm vào
   cuối `~/venvs/co2full_preproc/bin/activate`:
   ```bash
   export JAVA_HOME="<preprocessing>/tools/jdk-21..."
   export PATH="$JAVA_HOME/bin:$PATH"
   export GHIDRA_HOME="<preprocessing>/tools/ghidra_11.4.3_PUBLIC"
   ```
3. **Ghidra 11.4.3** và **Qiling rootfs**: như các bước tương ứng trong `setup.sh` (`wget` + `unzip`,
   `git clone --sparse`), không cần quyền root.
4. **Rootfs glibc 2.36 không dùng Docker:** tải `libc6_2.36-9+deb12u*_amd64.deb` và
   `libgcc-s1_12.2.0-14+deb12u1_amd64.deb` từ `deb.debian.org/debian/pool/main/`, giải nén bằng
   `dpkg-deb -x`, rồi copy 6 file (`libc.so.6 libdl.so.2 libm.so.6 libpthread.so.0 libgcc_s.so.1
   ld-linux-x86-64.so.2`) vào `qiling_rootfs/x8664_linux_glibc236/lib/x86_64-linux-gnu/` và
   `ld-linux-x86-64.so.2` vào `.../lib64/`. **Lấy file thật trong `lib/x86_64-linux-gnu/` của gói,
   không `cp -L` symlink `lib64/ld-linux-x86-64.so.2`**: symlink đó là đường dẫn tuyệt đối nên
   `cp -L` sẽ copy `ld.so` của chính máy host (xem ghi chú ở trên).
5. Mẫu test trong `tests/bin/` đã build sẵn; chỉ cần Docker khi muốn build lại (`tests/build_samples.sh`).

## Chạy

```bash
python run_pipeline.py sample.bin                       # tự detect, bypass nếu clean
python run_pipeline.py sample.bin --force --output-dir ./output
python run_pipeline.py sample.bin --skip-ghidra              # nhanh, chỉ 0.1–0.2b (FLOSS đã tắt mặc định)
python run_pipeline.py sample.bin --floss                    # BẬT FLOSS (opt-in): cần flare-floss, +~2–10 phút/binary
python run_pipeline.py sample.bin --no-call-args             # tắt B3 (chuỗi tham số lời gọi API)
python run_pipeline.py sample.bin --no-call-targets          # tắt A3 (import gọi gián tiếp, không qua PLT/GOT)
python run_pipeline.py sample.bin --no-image-diff            # tắt B2 (so ảnh .data/.bss lúc entry và lúc exit)
python run_pipeline.py sample.bin --run "" --run=--help --run "{self}" --stdin-file in.txt   # A4: nhiều lần chạy
python run_pipeline.py sample.bin --runs-file runs.json      # A4: [{"argv": "-e {self}", "stdin": "...", "stdin_file": "..."}]
python run_pipeline.py sample.bin --floss --floss-types decoded  # C3: chỉ một số loại chuỗi FLOSS (cần --floss)
python run_pipeline.py sample.bin --floss --no-floss-cache        # C3: chạy lại FLOSS dù đã có trong cache (cần --floss)
python evaluate.py                                      # chạy toàn bộ mẫu, ghi output/evaluation/evaluation.md
```

Output `output/<binary>/`:

| File | Nội dung |
|---|---|
| `normalized.bin` | binary sau unpack (hoặc bản copy nếu không packed) |
| `recovered_imports.json` | `{"0x4040a0": "puts", ...}` — địa chỉ link-time của **slot con trỏ** và **call site** |
| `recovered_strings.json` | string FLOSS + string chỉ xuất hiện lúc chạy |
| `recovered_anchors.json` | cùng dữ liệu, nhưng mỗi string/import là một bản ghi có **vị trí** (xem dưới) |
| `deobfuscated.bin` | binary đã patch bỏ dispatcher CFF và các lệnh đọc biến opaque BCF (đầu vào của Ghidra, hoặc của IDA) |
| `clean_pseudocode/0x%08x.c` | pseudocode mỗi hàm (địa chỉ link-time, khớp IDA) + `index.json` (tên, calls) |
| `stage0_report.json` | toàn bộ signal, phương thức unpack, thống kê unflatten, lỗi nếu có. Mỗi nguồn 0.2b có `status`: `ok` / `missing` / `timeout` / `incomplete` / `error` / `disabled`, cùng `skipped_size` (FLOSS, file lớn hơn `FLOSS_MAX_SIZE_MB`) và `unsupported` (Qiling, binary không phải Linux ELF x86/x86-64). Kết quả rỗng chỉ có nghĩa "không có gì bị giấu" khi status là `ok`. Với Qiling, `ok` nghĩa là chương trình **đã gọi exit**. Hết giờ thì Qiling có lúc dừng êm, có lúc ném `UcError`; cả hai đều được ghi là `timeout`. `anchors` đếm trên cặp (kind, value) **duy nhất**, tách import và string |

`recovered_anchors.json` = `{"format": 1, "binary", "load_base", "anchors": [...]}`. Mỗi anchor:

```json
{"kind": "str", "value": "Hello, hidden world!", "source": "floss_decoded",
 "data_addr": "0x404020", "used_at": [], "decoded_at": "0x401173", "decoding_routine": "0x401320"}
```

| `source` | `data_addr` | `used_at` | Trường thêm |
|---|---|---|---|
| `floss_decoded` | `address` của FLOSS (chỉ khi `GLOBAL`) | — | `decoded_at` (lệnh gọi hàm giải mã), `decoding_routine`, `address_type` |
| `floss_stack`, `floss_tight` | — | — | `function`, `program_counter` |
| `dynamic_image` | đầu đoạn printable quét được trong `.data/.bss` (có thể lệch, nên so theo khoảng) | — (gán ở bước sau) | `size` |
| `dynamic_heap` | — | — | `runtime_addr`, `suspect_leftover` |
| `dynamic_call_arg` (B3) | — | **call site** đã chạy tới | `api`, `arg` (`arg2`, `%s@arg3`), `region` (`stack`/`heap`/`image`/`other`), `arg_addr` (chỉ khi `image`) |
| `dlsym`, `GetProcAddress` (`kind: "import"`) | ô con trỏ đầu tiên | call site **đã chạy tới** | `slots`, `library`, `resolver_call_site` |
| `call_target` (A3, `kind: "import"`) | ô con trỏ của `call [mem]` nếu nằm trong image | call site **đã chạy tới** | `slots`, `library`, `resolved_value` |

Mốc 4 thêm các trường:
- `runs` (A4): chỉ số các lần chạy đã thấy bản ghi, trên mọi bản ghi Qiling.
- `static_duplicate: true` (B2): bản ghi `dynamic_image` nằm trên byte đã đổi, nhưng nội dung trùng một chuỗi tĩnh của file.

`used_at` chỉ chứa nơi **đã quan sát thấy dùng** giá trị. Nơi giá trị được **tạo ra** nằm ở trường riêng
(`decoded_at`, `function`, ...), vì nơi tạo chưa chắc là nơi dùng: trong `test_hidden`, `msg2` được giải mã
trong `copy_secret` nhưng bản sao của nó được `main` in ra. FLOSS cũng báo `copy_secret` là một "hàm giải mã" của `msg2`.

`suspect_leftover` đánh dấu chuỗi heap nghi là mảnh của bộ đệm đã `free()`. Chuỗi chỉ bị đánh dấu, không bị xoá
khỏi anchors: `null`, hoặc `{"reason", "of": <chuỗi gốc>}`.

| `reason` | Điều kiện | Trong `recovered_strings.json` |
|---|---|---|
| `tcache_tail` | `free()` ghi đè 2 word đầu chunk (`next`, rồi `tcache_key` ngẫu nhiên; 8 byte/word trên 64-bit). Cần **cả ba**: chuỗi = `rác + orig[16:]`; rác **≤ 8 byte**, vì `next` là con trỏ có byte cao bằng 0 nên chuỗi in được chỉ có thể bắt đầu trong key; và đầu chunk suy ra (`addr + len(rác) − 16`) **căn lề 16 byte** như kết quả của `malloc` | bỏ ra |
| `tcache_header` | nằm trọn trong 16 byte header của một chunk `tcache_tail` (byte của key tình cờ in được) | bỏ ra |
| `tail_of` | chỉ là đuôi của một chuỗi dài hơn, ở vị trí bất kỳ. Thường là chuỗi thật (`password` / `Enter password`) | **giữ** |

Giới hạn còn lại: một chuỗi thật nằm ở địa chỉ ≡ 12 (mod 16), tức không phải đầu một vùng `malloc` (bên trong struct,
bộ đệm stdio), mà lại có đuôi trùng `orig[16:]` của chuỗi khác và ≤ 8 ký tự khác ở đầu
(`/tmp/config.json` / `/usr/local/share/config.json`), vẫn bị coi là `tcache_tail`. Có test ghi lại trường hợp này.
Adapter (dưới đây) không loại anchor chỉ vì nhãn này.

**`dynamic_call_arg` (B3).** Quét image/heap lúc chương trình kết thúc sẽ bỏ sót chuỗi giải mã **trên stack** và chuỗi
**bị xoá/`free` sau khi dùng**. Vì vậy, mọi lệnh `call` trong image đi tới một API đã biết đều được hook **trước khi
chạy**, và các tham số chuỗi **đầu vào** của API được đọc ra (`qiling_scripts/call_args.py`). Đích của lời gọi được xác
định theo ba cách:
- `call <PLT>` và `call [GOT]`: lấy tên từ relocation, kể cả IFUNC như `strlen`.
- `call reg` và `call [mem]`: đọc địa chỉ đích lúc chạy, rồi tra tên trong kết quả `dlsym` của chính lần chạy đó, hoặc trong `.dynsym` của thư viện đã map.

Tham số nào là "đầu vào" được quy định cố định cho từng API (`INPUT_ARGS`):
- `printf`/`fprintf`/`snprintf`/`__*_chk`: format string, và các tham số `%s` mà format đó nêu tên.
- `puts`, `fopen`, `strcmp`, `getenv`, `dlsym`, …: các tham số là chuỗi.
- `fwrite(ptr, size, n, …)`, `write(fd, buf, n)`, `send`: đọc đúng số byte được ghi (`LEN_ARGS`). Trước bản sửa ở vòng review
  mốc 3, một chuỗi giải mã in bằng `fwrite` bị gán nhãn `stdout` rồi bị loại (mẫu `test_writes.c`).
- **Không bao giờ đọc bộ đệm đích** (`snprintf(str, …)`, `strcpy(dest, …)`), vì lúc gọi nó chưa được ghi.
- Chuỗi tĩnh không được ghi lại: chuỗi có trong `strings` của file, hoặc có con trỏ trỏ vào image và byte trùng với byte của
  file tại địa chỉ đó (gồm cả chuỗi bị gộp đuôi trong `.rodata`).
- Chỉ hỗ trợ x86 và x86-64.

**`generated` (B4).** Chuỗi là output của chương trình thì được **đánh dấu, không bị xoá**:
`{"reason": ..., "api", "call_site"}`. Đánh dấu áp dụng cho mọi bản ghi động có cùng giá trị.

| `reason` | Điều kiện | Ví dụ |
|---|---|---|
| `formatted` | đích của `sprintf`/`snprintf`/… (đọc khi lời gọi trả về). Nếu emulation dừng (timeout) khi lời gọi chưa trả về, chuỗi viết dở trong bộ đệm đích cũng được đánh dấu, kèm `"unfinished": true` | `value=42`, `Hello, BinKit!`, `0x8b)` (dở dang của `(0x8b)`) |
| `composed` | một lần copy của thư viện (`memcpy`/`stpcpy`/`strcat`/…) ghi một mảnh bắt đầu **bên trong** chuỗi, tức chuỗi được ghép lúc chạy. Một `strcpy` chép cả chuỗi đã giải mã thì không tính | `getenv("HOME") + "/.a2ps/a2psrc"` (BinKit a2ps) |
| `stdout` | một dòng chương trình in ra mà không phải chuỗi đầu vào của lời gọi nào (`puts(msg)`, `fwrite(msg, …)` thì không tính). **Không bao giờ** gán cho `dynamic_image`: chuỗi giải mã tại chỗ là chuỗi của chính chương trình, dù được in bằng API nào | `sum=13, product=42` |
| `argv_env` | **chứa** argv, tên chương trình, biến môi trường, hostname của Qiling (`uname`), hoặc đường dẫn host mà chương trình nhìn thấy qua `/proc/self/exe`. Hoặc **là trọn một hay nhiều thành phần** của các đường dẫn đó, với điều kiện kết thúc bằng `/` (mảnh của một lần duyệt đường dẫn) hoặc dài ≥ 6 ký tự. Một chuỗi thật như `"/tmp"` hay `"linux"` không bị đánh dấu chỉ vì đường dẫn rootfs chứa nó | `ql_vm`, `qiling_rootfs/` |
| `piece` | (chỉ `dynamic_call_arg`/`dynamic_heap`) là chuỗi con thật sự của một chuỗi tĩnh dài hơn, kể cả khi đổi hoa/thường hoặc bỏ `/` ở hai đầu: mảnh đường dẫn, tên section đọc từ file đầu vào | `bin/` của `…/gogo/bin`, `.plt` của `.rela.plt`, `_jv_registerclasses` |

**`call_target` (A3).** Mọi lệnh `call` trong image không đi qua PLT/GOT tĩnh (`call reg`, `call [mem]`, `call imm` ra ngoài
image) được hook. Lúc chạy, đích của lệnh được đọc ra, rồi đặt tên theo kết quả `dlsym` của lần chạy hoặc theo `.dynsym` của
thư viện đã map. Một địa chỉ trong `.dynsym` thường có nhiều tên (`printf`/`_IO_printf`, `fwrite`/`_IO_fwrite`,
`fopen`/`fopen64`/`_IO_fopen`). Tên được chọn theo thứ tự: tên có trong bảng API của B3 hoặc `DBs/libc_functions.json`, rồi
tên không bắt đầu bằng `_`, rồi tên ngắn nhất (`canonical_name`). Nhờ vậy anchor không bị `ContextGener` lọc mất và B3 vẫn
hook đúng API khi nó được gọi gián tiếp. Đích là một hàm thư viện thì thành một import anchor:
- `used_at` là call site.
- `slots` là ô con trỏ, chỉ với `call [mem]` và khi ô nằm trong image.

Hai loại bị loại:
- **Import tĩnh.** IDA đã thấy chúng, kể cả khi được gọi qua con trỏ (`atoi` trong `test_apihash`).
- **Lời gọi bên trong thư viện**, vì chỉ call site trong image được hook.

Cách này bắt được API hashing không dùng `dlsym` (`dl_iterate_phdr`, duyệt `.dynsym`, so hash). Kết quả trùng với `dlsym` thì
adapter gộp theo (kind, value).

**Nhiều lần chạy (A4).** `--run`, `--stdin-file`, `--runs-file`; mặc định một lần, không tham số, stdin rỗng. stdin
của chương trình luôn là luồng ảo, không bao giờ là terminal của host. Mỗi lần chạy:
- có stdin riêng;
- argv và từng dòng stdin của chính lần đó được thêm vào `argv_env`. Một giá trị **chứa** input của lần chạy là echo, được đánh dấu.
  Chiều ngược lại không áp dụng: từ khoá `unlock` được giải mã vẫn được giữ dù stdin là `unlock please`.

Bản ghi của các lần chạy được gộp:
- Heap gộp theo giá trị; image theo (giá trị, `data_addr`); `dynamic_call_arg` theo (giá trị, API, tham số, call site); import theo tên.
- `used_at` và `slots` lấy hợp; bản ghi có thêm trường `runs`.
- `generated` chỉ được giữ khi **mọi** lần chạy thấy giá trị đều đánh dấu nó. Một chuỗi xuất hiện không bị đánh dấu ở lần chạy không
  có input đó là chuỗi của chương trình.
- Phần quét tĩnh (header, chuỗi tĩnh, call site) được tính một lần cho tất cả các lần chạy.

`stage0_report.json` có `strings.runs` cho từng lần chạy: argv, số byte stdin, `status`, `elapsed_s` (emulation), `wall_s`
(cả khởi tạo) và số chuỗi. `dynamic_status` là trạng thái của lần chạy đầu tiên không `ok`. Hook `dlsym` (`hook_imports`) vẫn
chỉ chạy một lần, không tham số. Import chỉ xuất hiện ở các lần chạy khác vẫn được A3 bắt qua `call_target`.

**So ảnh image (B2).** Khi chương trình tới **entry point của chính nó**, các segment ghi được của image được chụp lại. Lúc này
ld.so đã relocate xong, nhưng chưa có mã nào của chương trình chạy, kể cả constructor. Lúc exit, chỉ chuỗi nằm trên **byte đã đổi**
được giữ:
- Chuỗi giải mã vào `.data` mà trùng một literal `.rodata` vẫn được giữ (`static_duplicate`). Trước đây nó bị bỏ vì "có trong file".
- Con trỏ đã relocate trước entry (byte cao `0x55` của PIE đọc thành `UUUU`) không còn là chuỗi mới.
- Chuỗi trùng một chuỗi tĩnh **chỉ có trong section thực thi** thì bị bỏ (`code_duplicates`). Đó là byte của chính file được đọc
  làm input (BinKit `as -o x <self>`, nếu không sẽ có `AWAVSH`, `H;7A`, …).
- Chuỗi nằm trọn trong một word đã căn lề mà giá trị là một địa chỉ đã map cũng bị bỏ (`pointer_bytes`), ở cả image lẫn heap.
  Tính cả con trỏ `next` của tcache bị glibc ≥ 2.32 mã hoá (safe-linking: `next ^ (addr >> 12)`, với `next = NULL` thì còn lại
  chính khoá).
- `inside_scalar_variable` của adapter vẫn áp dụng: biến `qword` đổi giá trị, byte 4..7 đọc thành `ABCD`.
- Heap giữ quy tắc cũ (không có trong file).
- Không chụp được (chương trình dừng trước entry) hoặc `--no-image-diff`: dùng lại quy tắc cũ.

**FLOSS (C3).**
- **Loại chuỗi:** `floss --only <loại>`, cấu hình bằng `FLOSS_TYPES` / `--floss-types`; mặc định `stack,tight,decoded`.
  Chuỗi static không bao giờ được yêu cầu: chuỗi có sẵn trong file thì IDA đã thấy.
- **Ngưỡng kích thước:** file lớn hơn `FLOSS_MAX_SIZE_MB` (mặc định 16, bằng giới hạn của chính FLOSS khi không có `-L`) cho
  `skipped_size`.
- **Cache:** kết quả `ok` được cache trong `FLOSS_CACHE_DIR` (mặc định `output/.floss_cache`; chuỗi rỗng là tắt), khoá là
  SHA-256 của file được phân tích (`normalized.bin`), phiên bản FLOSS và các loại chuỗi. Khi trúng cache, `elapsed_s` là thời gian
  FLOSS ban đầu và `cache_load_s` là thời gian đọc cache. `timeout` / `error` không được cache.
- **Giới hạn theo hàm:** FLOSS 3.2 không có tuỳ chọn dòng lệnh cho việc này. Bên trong FLOSS có giới hạn cố định: 20.000 lệnh
  emulate cho mỗi hàm giải mã (`DS_MAX_INSN_COUNT`), 300 lần quay lại cùng địa chỉ, 10.000 lệnh cho tight string. Không có giới
  hạn thời gian theo hàm; vì vậy pipeline giữ giới hạn theo binary (`FLOSS_TIMEOUT`, `FLOSS_MAX_MEM_GB`).

**Phạm vi Qiling (A6 bỏ).** Khôi phục bằng Qiling (chuỗi, import, A3, A4, B2–B4) chỉ dành cho **Linux ELF x86/x86-64**. Binary
khác (PE, ARM, MIPS) cho `dynamic_status` và `imports.status` là `unsupported`, kèm lý do, thay vì `error`. FLOSS, unpack và
unflatten vẫn chạy như cũ.

Giá trị anchor giữ **nguyên văn**, kể cả `\n` cuối (`"sum=%d, product=%d\n"`), như IDA và bản clean.
`recovered_strings.json` vẫn cắt `\r\n` ở hai đầu như trước.

Mọi địa chỉ là VA link-time (đã trừ load base của PIE, và base riêng của FLOSS/vivisect), khớp với IDA/Ghidra.
Các bản ghi **chưa gộp** giữa các nguồn: cùng một chuỗi có thể xuất hiện một lần từ FLOSS và một lần từ Qiling.

## Đưa vào Co2FuLL: `augment_dg.py`

Co2FuLL (`core/context.py`) chỉ thấy một anchor khi nó là **node** trong `.dg`, có cạnh **từ hàm dùng nó**.

Phụ thuộc ngoài stage 0: `networkx` và `cptools` (đã có trong `requirements.txt`; `ContextGener` của Co2FuLL
import `cptools`), và `DBs/libc_functions.json` + `DBs/useless_functions.json` của Co2FuLL (nằm trong bộ dữ liệu
tải về, bị git-ignore). Thiếu `DBs/` hoặc `cptools` thì các test liên quan **tự skip và ghi rõ lý do**.
Adapter đọc `recovered_anchors.json` (không dùng `recovered_strings.json`) và chạy IDA trên **chính database đã
xuất `.dg`**, nên địa chỉ hàm khớp với đồ thị. Co2FuLL không bị sửa.

```bash
export IDA_PATH=/path/to/idat            # IDA 9: idat (bản 7.x: idat64)
# .dg như pipeline gốc: IDA_scripts/cli_idbs.py rồi IDA_scripts/IDA_DG/cli_DG.py
python run_pipeline.py X.elf --force --skip-ghidra --output-dir out
python augment_dg.py --dg X.dg --idb X.i64 --anchors out/X/recovered_anchors.json \
                     --out X.recovered.dg --report X.recovered.json
```

| Bước | Quy tắc |
|---|---|
| Import → hàm | hàm **đọc** ô con trỏ (xref tĩnh của IDA, gồm cả nhánh chưa chạy tới: A2) + call site lúc chạy. Hàm chỉ **ghi** ô (resolver) bị loại |
| String có địa chỉ → hàm | hàm tham chiếu biến (so theo **khoảng** `[item_head, data_addr+size]`), trừ hàm chỉ ghi và **hàm giải mã** (B5): `decoding_routine` của FLOSS và hàm trong `.init_array`. Ngoại lệ: nếu hàm giải mã là hàm duy nhất tham chiếu và chỉ chạm ≤ 2 chuỗi khôi phục thì vẫn là hàm dùng (`copy_secret`) |
| String không có địa chỉ | stack string của FLOSS → `function`, **chỉ khi** hàm đó dựng chuỗi từ hằng: mọi byte phải nằm đúng các offset liên tiếp trong frame mà các lệnh ghi hằng tạo ra (`mov [rbp-k], imm`, hoặc `movabs reg, imm` rồi `mov [rbp-k], reg`; IDA thu thập ở `stack_stores`, chỉ trên x86/x86-64). Không khớp thì loại (`stack_bytes_not_constants`): trên OLLVM `-fla`, FLOSS báo các giá trị dispatcher tràn ra stack (`"fG5JZm=Ay"`, `"33jY"`) như chuỗi stack, và byte của chúng không có trong file. Không có dữ kiện (kiến trúc khác) thì không quyết định gì. `decoded_at` chỉ là gợi ý, **tắt mặc định** (`--use-hints`): trên `test_ollvm` nó chỉ gắn rác FLOSS (`"\t3Ibe @"`) vào `main` |
| Chuỗi tham số (B3) | `dynamic_call_arg` → hàm chứa **call site**. Không áp dụng khi chuỗi cũng có vị trí toàn cục trong image (`has_global_location`): xref tĩnh của biến quyết định, còn lời gọi ở hàm khác chỉ thấy một bản sao (`test_hidden`: `main` `puts` bản sao trên heap do `copy_secret` trả về). Địa chỉ phải nằm trong một segment, vì FLOSS đôi khi gọi heap của trình giả lập là `GLOBAL` (`0x94960000`) |
| Loại | output của chương trình (`generated` → `program_output`), byte in được nằm giữa một biến `word`/`dword`/`qword` (`inside_scalar_variable`: số nguyên lúc chạy), không gắn được vào hàm nào (mảnh `ecoded`), con trỏ đã relocate (IDA có fixup: `UUUU` = `__dso_handle` trên PIE), chuỗi là tên API/thư viện đã khôi phục thành import (`memset`, `libc.so.6`). `suspect_leftover` **không** tự loại anchor |
| Gộp | theo (kind, value); hợp các hàm dùng và nguồn |
| Node | import → `type="func"`, `tags=["FUNC_THUNK","RECOVERED"]`, id = ô con trỏ. String → nếu IDA có node chuỗi mã hoá trong khoảng địa chỉ đó thì **thay `value`** (giữ `orig_value`), không thì node `type="str"` mới; tag `RECOVERED` |
| Ablation (RQ5) | `--no-call-args` (bỏ qua `dynamic_call_arg`), `--keep-generated` (giữ output của chương trình). Cùng một output stage 0; `evaluate_context.py --run … --ablation` in cả ba biến thể |
| Tuỳ chọn | `--drop-resolver-apis` (bỏ cạnh tới thunk `dlopen`/`dlsym`/…), `--drop-encrypted-api-names` (bỏ node chuỗi mã hoá của tên API, vd `')4*(34.<Z'` = `snprintf`). Cả hai sửa node/cạnh có sẵn nên tắt mặc định |

`context.py` chỉ nhận API có trong `DBs/libc_functions.json`: `dlopen`/`dlsym` và API Windows không có trong đó
nên không thành anchor; báo cáo của adapter liệt kê chúng ở `db_filter.ignored_by_context`.

**Context trước/sau so với bản clean** (`python evaluate_context.py --run <obf> --clean <clean> --ablation`),
ContextGener thật. Mỗi mẫu có một bản clean cùng mã nguồn:
- `test_ollvm*` so với `test_clean_O0` (`test_subject.c`, `clang -O0`).
- `test_callargs` so với bản `-DCLEAN` của chính nó (literal thay cho chuỗi mã hoá).
- `test_hidden` so với `test_hidden_clean.c` (cùng `main`/`copy_secret`, gọi libc trực tiếp).

Recall trước → sau, và số anchor thêm vào (đúng / nhiễu), ở khoảng cách 1:

| Mẫu | Trước | B3 tắt | B3 bật, B4 tắt | B3 + B4 (**mặc định**) |
|---|---|---|---|---|
| `test_callargs` (chuỗi trên stack, chuỗi bị xoá sau khi dùng) | 0.67 (8/12) | 0.67 · 0 / 0 | 1.00 · 4 / 1 | **1.00 · 4 / 0** |
| `test_hidden` (giấu import + XOR) | 0.00 (0/10) | 1.00 · 10 / 0 | 1.00 · 10 / 1 | **1.00 · 10 / 0** |
| `test_hidden_pie` | 0.00 (0/10) | 1.00 · 10 / 0 | 1.00 · 10 / 1 | **1.00 · 10 / 0** |
| `test_ollvm_sobf` (OLLVM + mã hoá chuỗi) | 0.60 (12/20) | 1.00 · 8 / 0 | 1.00 · 8 / 1 | **1.00 · 8 / 0** |
| `test_ollvm` (không giấu gì) | 1.00 (20/20) | 1.00 · 0 / 0 | 1.00 · 0 / 1 | **1.00 · 0 / 0** |

Ở mọi khoảng cách, kết quả giống hệt: B3 + B4 đạt recall 1.00 và 0 nhiễu trên cả 5 mẫu. Với `test_callargs`, recall là
0.65 → 1.00 (15 → 23 / 23).
- Ở cột "B3 bật, B4 tắt", anchor nhiễu là output của chương trình: `session-token=7`, `value=42`, `Hello, BinKit!`. B4 loại đúng chúng.
- Nếu không có quy tắc `has_global_location`, B3 sẽ gắn `"secret message decoded"` vào `main` của `test_hidden`, vì `main` in
  bản sao trên heap.

Test theo mã nguồn của `test_hidden` vẫn giữ nguyên:
- `main` nhận `puts`, `snprintf`, `free`, `"Hello, hidden world!"`, `"value=%d"`.
- `copy_secret` nhận `strlen`, `malloc`, `memset`, `strcpy`, `"secret message decoded"`.
- `decode`/`resolve`/`resolve_all` không nhận gì.

Chưa làm: binary bị pack (`.dg` của Co2FuLL dựng từ file gốc, còn anchor có địa chỉ của `normalized.bin`),
PE/Windows.

### Trên BinKit RQ5/RQ6 (`python evaluate_rq56.py`)

50 binary của `Data_RQ5_RQ6` (A: sub/bcf/fla/all, B: clean; a2ps + binutils, `clang -O0`, đã strip). Dùng IDB và `.dg`
có sẵn (`IDBs/RQ56_*`, `DBs/RQ56_*-DGs`, chỉ đọc; IDA chạy trên bản sao), stage 0 với `--force`, không gỡ CFF. Context
của mỗi hàm được so với bản clean (B), ghép hàm theo `Data_RQ5_RQ6/ground_truth`: 17.182 hàm mỗi bộ; 27.518 cặp
(hàm, anchor) ở khoảng cách 1 và 340.341 ở mọi khoảng cách.

| Quy tắc chuỗi stack của FLOSS | sub | bcf | fla | all | B (clean) |
|---|---|---|---|---|---|
| gắn vào `function` của FLOSS (bản đầu của mốc 2) | 3 | 0 | **4.654** | **2.829** | 2 |
| + byte phải nằm trong lệnh ghi hằng | 2 | 0 | 64 | 122 | 0 |
| + bắt đầu ở đầu một lệnh ghi, NUL theo sau, bỏ ô bị ghi nhiều giá trị (**hiện tại**) | **0** | **0** | **0** | **0** | **0** |

(Số anchor nhiễu được thêm ở khoảng cách 1.) Với quy tắc hiện tại, cả 7.811 "chuỗi stack" FLOSS báo trên 50 binary đều bị
loại (`stack_bytes_not_constants`); 1.355 anchor khác không gắn được vào hàm nào. **Adapter không thêm gì**, đúng hay nhiễu:
OLLVM sub/bcf/fla không giấu chuỗi hay import, nên recall trước đã là 1,00 (bản `fla`/`all` có thêm `memset` mà bản clean không
có; adapter không thêm cái đó). Bộ này chỉ đo được **nhiễu**, không đo được lợi ích; muốn đo lợi ích cần binary có mã hoá chuỗi
hoặc giấu import (như `test_ollvm_sobf`, `test_hidden`). Chuỗi stack thật vẫn được giữ: `tests/samples/test_stackstr.c`
(dựng từng byte, và `movabs` + `mov qword`), test `test_ida_real_stack_strings_kept`.

**Mốc 3: nhiễu sau khi bật B3** (`evaluate_rq56.py --work output/rq56_m3 --reuse-floss output/rq56_eval [--with-args]`).
Lần chạy này dùng lại bản ghi FLOSS của lần chạy trước, vì FLOSS mất hàng giờ và cho kết quả không đổi. Mọi phần Qiling
đều chạy lại. Có hai cấu hình:
- **Không tham số**, như stage 0: binutils chỉ đi tới thông báo usage. Có 3.330 lời gọi API được hook, sinh 100 bản ghi `dynamic_call_arg`.
- **`--with-args`**: mỗi chương trình nhận một file đầu vào (`nm <self>`, `ar t <self>`, `a2ps <self>`, …), nên đi sâu hơn.
  Có 1.276.089 lời gọi API được hook (kể cả `fwrite`/`write`), sinh 2.719 bản ghi `dynamic_call_arg`.

Số anchor nhiễu được thêm (khoảng cách 1; trong ngoặc là mọi khoảng cách):

| Cấu hình | Biến thể | sub | bcf | fla | all | B (clean) |
|---|---|---|---|---|---|---|
| không tham số | B3 tắt | 0 | 0 | 0 | 0 | 0 |
| | B3 bật, B4 tắt | 5 | 5 | 5 | 5 | 5 |
| | **B3 + B4** | **0 (0)** | **0 (0)** | **0 (0)** | **0 (0)** | **0 (0)** |
| `--with-args` | B3 tắt | 0 | 0 | 0 | 0 | 0 |
| | B3 bật, B4 tắt | 543 | 498 | 505 | 490 | 518 |
| | **B3 + B4** | **2 (30)** | **2 (30)** | **2 (30)** | **2 (30)** | **2 (30)** |

- B4 loại 2.865 bản ghi là output của chương trình. Trong 2.719 bản ghi `dynamic_call_arg`, nhãn được gán như sau:
  - `formatted`: 2.128
  - `argv_env`: 265
  - `piece`: 271 (`.plt`, `.got` đọc từ file đầu vào; mảnh của đường dẫn cấu hình)
  - `composed`: 45
  - không có nhãn: 10
- Số liệu đo sau bản sửa `fwrite`/`write` ở vòng review. Các output in bằng `fwrite` giờ thành chuỗi đầu vào của B3, nhưng hầu hết
  là kết quả `formatted`, nên nhiễu sau B4 không tăng.
- Nhiễu còn lại chỉ là `foo::bar()`: `c++filt` demangle tham số `_ZN3foo3barEv` của nó, đúng giới hạn đã nêu (biến đổi từ input).
- Recall không đổi (1,00), vì bộ này không giấu gì.
- Hai bản sửa Qiling (`dup`/`fcntl`, `AF_UNIX`) giúp a2ps và gprof chạy thật. Nhờ đó lộ ra một loại nhiễu cũ của
  `dynamic_image`: byte cao của một biến `qword` trong `.bss` tình cờ in được (`YD`, `"#e3`, trong `as`). Loại này nay bị bỏ bằng
  `inside_scalar_variable`.

**Mốc 4** (cùng cách đo; FLOSS dùng lại từ `output/rq56_eval`).

Recall trên mẫu (so với bản `-DCLEAN`, B3+B4, khoảng cách 1 / mọi khoảng cách; không mẫu nào thêm nhiễu):

| Mẫu | Mục | Tắt | Bật |
|---|---|---|---|
| `test_apihash` (API hashing qua `dl_iterate_phdr`, có `printf` với bí danh `_IO_printf`) | A3 | 0,625 / 0,538 | **1,0 / 1,0** |
| `test_inputs` (chuỗi chỉ giải mã với `--debug` / stdin `unlock…`) | A4: 1 lần chạy → 3 lần | 0,625 / 0,6 | **1,0 / 1,0** |
| `test_datadup` (`.data` trùng literal `.rodata`; FLOSS tắt ở cả hai) | B2 | 0,857 / 0,909 | **1,0 / 1,0** |

Với `test_datadup`, FLOSS cũng giải được vòng XOR đơn giản này, nên khi bật FLOSS thì recall đã là 1,0 ngay cả khi tắt B2.

BinKit (50 binary, số anchor nhiễu thêm vào mỗi bộ ở khoảng cách 1, trong ngoặc là mọi khoảng cách; recall vẫn 1,00):

| Cấu hình | sub | bcf | fla | all | B | Stage 0 không FLOSS / binary (TB, max) |
|---|---|---|---|---|---|---|
| A3, không tham số | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 6,5 s, 25,5 s |
| A3, `--with-args` | 2 (30) | 2 (30) | 2 (30) | 2 (30) | 2 (30) | 12,9 s, 84,7 s |
| A4: 4 lần chạy (`""`, `--help`, `--version`, file input) | 2 (30) | 2 (30) | 2 (30) | 2 (30) | 2 (30) | 15,2 s, 90,4 s |
| **B2 + A4** (hiện tại, mặc định B2 bật) | **2 (30)** | **2 (30)** | **2 (30)** | **2 (30)** | **2 (30)** | 15,5 s, 92,1 s |

- **A3:** không tìm thấy `call_target` nào trên BinKit (binutils/a2ps gọi thư viện qua PLT, không giấu import). A3 chỉ có tác dụng
  trên mẫu. Tắt A3 cũng không đổi nhiễu.
- **A4:** thời gian emulate trung bình mỗi lần chạy: không tham số 0,55 s, `--help` 0,51 s, `--version` 0,49 s, file input 7,1 s
  (5/50 hết giờ ở mức 60 s, giống `--with-args`). Trước khi quét tĩnh được tính một lần cho mọi lần chạy, mỗi lần chạy tốn thêm
  khoảng 4–5 s khởi tạo (TB 30,9 s / binary).
  - Bản ghi chuỗi chỉ có ở các lần chạy thêm: 2.105 `formatted`, 395 `argv_env`, 344 `piece`, 338 `composed`, 180 `stdout`, 193 không
    có nhãn. Những bản ghi không nhãn là bảng ký tự lúc chạy (`0123456789`, `abcdefghijklmnopqrstuvwxyz`), danh sách CPU của `as`,
    chuỗi tuỳ chọn `getopt`; không bản ghi nào gắn được vào một hàm thành nhiễu.
  - Nhiễu còn lại vẫn chỉ là `foo::bar()` của `c++filt`.
- **B2:** ảnh chụp lúc entry có ở cả 50/50 binary (8,1 MB tổng cộng). Số bản ghi `dynamic_image` tăng từ 82 lên 99:
  - 100 chuỗi nằm trên byte đã đổi.
  - 18 bản ghi `static_duplicate`, đều là `ffff.`/`ffffff.` do `as` đọc chính file của nó; không bản ghi nào gắn được vào hàm.
  - 218 chuỗi trùng mã máy bị bỏ (`code_duplicates`).
  - Không có con trỏ in được nào (`pointer_bytes` = 0), vì các binary BinKit không phải PIE.

  Recall và nhiễu không đổi. Bộ này không giấu chuỗi trong `.data`, nên B2 chỉ được kiểm về nhiễu.
- **Timeout làm kết quả không tất định:** trong một lần đo, `as` (A_bcf) dừng giữa một `sprintf(buf, "(0x%x)")`. Chuỗi dở
  `0x8b)` thành 1 anchor nhiễu (9 ở mọi khoảng cách). Bộ đệm đích của các lời gọi format chưa trả về nay được đánh dấu
  `formatted` (`unfinished`). Lần đo cuối không gặp lại trường hợp này; bản sửa được kiểm bằng unit test.

C3, FLOSS theo từng loại chuỗi (14 binary RQ56: `elfedit` và `fixnt` ở sub/bcf/fla/all/B và ở bộ `A/string_import`, `a2ps`
ở `fla`/`all`; cache tắt). Ở bộ `string_import`, FLOSS `decoded` tìm được 12 chuỗi trong `elfedit` và 2 trong `fixnt`:

| Binary | cả 3 loại | chỉ `stack` | chỉ `tight` | chỉ `decoded` | trúng cache |
|---|---|---|---|---|---|
| a2ps `all` | 255 s (214 decoded, 325 stack) | 193 s | 143 s (0) | 194 s | 0,92 s |
| a2ps `fla` | 179 s (213, 175) | 142 s | 102 s (0) | 140 s | 0,13 s |
| elfedit `all` | 19,9 s (32, 21) | 14,7 s | 10,9 s (0) | 17,3 s | 0,01 s |
| fixnt `all` | 16,2 s (13, 13) | 8,0 s | 5,8 s (0) | 14,0 s | 0,01 s |
| 10 binary còn lại | 7,8–27,7 s | 6,9–15,9 s | 5,2–11,8 s | 6,8–24,1 s | 0,01–0,02 s |

- **Thời gian không cộng dồn theo loại.** Phần lớn thời gian là vivisect phân tích workspace, việc này loại nào cũng phải làm:
  chỉ `tight`, không ra chuỗi nào, vẫn tốn 36–71 % (thường 55–65 %) thời gian của cả ba loại. Bỏ `stack` tiết kiệm khoảng 22–24 % trên a2ps.
- `tight` không cho chuỗi nào trên các binary này.
- Không yêu cầu loại `static` thì không mất anchor nào. Đó là chuỗi có trong file; IDA và `.dg` gốc đã có, và stage 0 chưa bao giờ
  yêu cầu chúng (`--no static` trước đây, nay là `--only stack tight decoded`).
- Trên BinKit, mọi anchor FLOSS đều bị adapter loại hoặc không gắn được (7.811 `stack_bytes_not_constants`), nên `--floss-types decoded`
  không làm mất anchor nào ở đây. Mặc định vẫn giữ cả ba loại, vì `stack` cần cho chuỗi stack thật (`test_stackstr`).
- Trên toàn bộ RQ56 (lần chạy mốc 2, 50 binary), FLOSS tốn 5,7 giờ: 21 lần hết giờ (600 s), 5 lần lỗi do vượt `FLOSS_MAX_MEM_GB`.
  Cache tránh phải chạy lại phần này khi chỉ đổi phần Qiling hoặc adapter.

### Bản sửa `IDA_scripts/IDA_DG/IDA_DG.py` (`caller.ea` → `caller.start_ea`)

IDA 9 không có `func_t.ea`: script gốc ném `AttributeError` ở cạnh gọi hàm đầu tiên và **không ghi ra `.dg` nào**.
Bản sửa so `start_ea`, nên nó bỏ đúng các cạnh `caller == callee`, tức **cạnh tự lặp (gọi đệ quy)**. Node callee luôn
được thêm trước, nên không có gì khác thay đổi. Các `.dg` BinKit của Co2FuLL (2025) **có** cạnh tự lặp, nghĩa là
trong IDA của tác giả, điều kiện đó không loại đệ quy. Kiểm chứng (`python check_ida_dg_fix.py ...`):

| Kiểm tra | Kết quả |
|---|---|
| Script gốc trên IDA 9.4 | `AttributeError: 'func_t' object has no attribute 'ea'`, không có `.dg` |
| Ngữ nghĩa gốc (bỏ điều kiện) và bản sửa, cùng IDB, 5 binary RQ56 (elfedit/nm fla, a2ps sub/clean/all) | giống hệt nhau (node, tag, cạnh, `called_ea`) **sau khi bỏ cạnh tự lặp**; ví dụ a2ps: 3593 → 3586 cạnh, khác đúng 7 cạnh tự lặp |
| Bản sửa và 90 `.dg` RQ56 có sẵn | 5/5 giống hệt: các `.dg` RQ56 vốn đã xuất bằng bản sửa |
| `ContextGener` có và không có cạnh tự lặp, 600 `.dg` (BinKit 2025 + RQ56): 496 file có tổng 3.928 cạnh tự lặp, 649.767 hàm, 5,4 triệu khoảng cách (hàm, anchor) | **0 khác biệt** (Dijkstra không bao giờ đi qua cạnh tự lặp) |

`ContextGener` là nơi duy nhất trong repo đọc `.dg`, nên kết quả context không phụ thuộc vào việc `.dg` được xuất bằng
script cũ hay mới, và không cần xuất lại 23.228 `.dg` BinKit. Nếu sau này có chỗ dùng bậc của node hoặc cấu trúc
đồ thị, thì phải xuất lại tất cả bằng cùng một phiên bản.

### Tên import trong pseudocode (A5): `ida_scripts/name_imports.py`

Chạy trên IDB **trước** khi xuất pseudocode bằng `IDA_scripts/IDA_code/IDA_code.py`:
- Đặt tên cho các ô con trỏ của import đã khôi phục.
- Gán cho mỗi ô kiểu "con trỏ tới prototype của API", lấy prototype từ type library của IDA (`gnulnx_x64`). Hex-Rays nhờ đó hiện đúng tên và kiểu tham số.
- Chỉ đổi tên và kiểu. Không hàm nào bị tạo, xoá hay dời chỗ; report có danh sách hàm trước và sau.

```bash
idat -A -S"ida_scripts/name_imports.py out/X/recovered_anchors.json report.json" X.i64   # mặc định plain; thêm " ptr" cho ablation
idat -A -S"IDA_scripts/IDA_code/IDA_code.py" -Ocode:X.code.json:funcs.json:functions X.i64
python evaluate_pseudocode.py --obf tests/bin/test_hidden --clean tests/bin/test_hidden_clean   # đo cả hai chế độ
```

| Chế độ | `main` của `test_hidden` |
|---|---|
| không đặt tên (binary đã strip) | `qword_4040A0(enc_msg1);`, `v5` có kiểu `__int64` |
| `ptr` | `ptr_puts(s: enc_msg1);`, `char *v5` |
| `plain` | `puts(s: enc_msg1);`, `char *v5` |

So với pseudocode của `test_hidden_clean` (`evaluate_pseudocode.py`):
- Độ giống là `difflib` trên chuỗi token, sau khi đổi tên biến cục bộ và bỏ comment stack.
- Lời gọi khớp là các hàm mà bản clean gọi và xuất hiện dưới dạng `name(`.

| | không đặt tên | `ptr_<api>` | `<api>` (`plain`) |
|---|---|---|---|
| `main` + `copy_secret` (không strip, ô vốn tên `p_<api>`): độ giống / lời gọi khớp | 0.50 / 1 of 8 | 0.68 / 1 of 8 | **0.73 / 8 of 8** |
| `main` (bản đã strip, ô tên `qword_…`) | 0.37 / 0 of 4 | 0.59 / 0 of 4 | **0.63 / 3 of 4** |

**Mặc định là `plain`**, vì nó gần bản clean hơn ở cả hai chỉ số: độ giống và lời gọi khớp (8/8 so với 1/8). LLM nhận được
đúng tên API như trong code bình thường. `ptr_<api>` cho biết lời gọi đi qua con trỏ, nhưng tên API không khớp nguyên văn với
bản clean. Chế độ này được giữ làm tuỳ chọn ablation. Nếu tên đã có người dùng (ví dụ thunk PLT của một import tĩnh cùng tên), IDA thêm hậu tố.

## Cách deobfuscate hoạt động

**Unpack (Qiling).** Theo dõi các page của image bị ghi; block đầu tiên chạy trên page vừa ghi
(đi vào từ code chưa bị ghi) là ứng viên OEP. Nếu unpacker đã khôi phục ELF header gốc trong
memory thì OEP = `e_entry` của header đó (bỏ qua các stub phụ như bộ de-filter của UPX), và image
được snapshot *trước* khi ld.so áp relocation → bản dump trùng byte-by-byte với bản gốc trong mọi
`PT_LOAD`.

**CFF (gói `cff/`, gọi từ `cff_unflatten.py`).** Mỗi hàm: dựng CFG (capstone) → biến state = stack slot được gán nhiều
hằng 32-bit ngẫu nhiên nhất → dispatcher = khối có nhiều predecessor nhất + các khối chỉ
load/so sánh state → với mỗi hằng state, emulate dispatcher bằng unicorn để tìm khối đích thật →
patch:

```
mov [S], C ; jmp loopEnd                               →  jmp succ(C)
mov R,A ; mov R2,B ; cmp.. ; cmovCC R,R2 ; mov [S],R ; jmp   →  cmp.. ; jCC succ(B) ; jmp succ(A)
```

**BCF.** Biến global opaque được xử lý ở hai chỗ:

1. **Trong binary** (`unflatten_binary(..., patch_opaque_loads=True)`, mặc định bật): mọi lệnh
   `mov reg, [g]` đọc một biến opaque `g` (luôn bằng 0 lúc chạy) được viết lại thành `mov reg32, 0`
   + `nop`. Bước này quét lại binary *sau* khi đã patch CFF, vì với `-fla -bcf` các lệnh đọc nằm trong
   điều kiện vừa được chép sang chỗ khác. Kết quả là `deobfuscated.bin` sạch với **mọi** decompiler
   (IDA, Ghidra...). Trên BinKit `elfedit -bcf -O0`: 816 lệnh được patch, Ghidra không dùng mẹo dưới đây
   vẫn không còn opaque predicate nào (283 → 0); `elfedit -all`: 780 lệnh, 0 bị bỏ qua. Hành vi chương
   trình không đổi (cùng mã thoát, stdout, stderr, file kết quả trên 7 bộ tham số).
2. **Trong Ghidra**: biến opaque được chuyển thành block memory read-only khởi tạo 0, nên decompiler
   tự fold opaque predicate và xoá nhánh giả (vẫn giữ, để xử lý cả các lệnh đọc không patch được). Vì một global bị nhận nhầm sẽ làm Ghidra
**xoá code thật một cách im lặng**, `find_opaque_globals` chỉ nhận một địa chỉ trong `.bss` khi
thoả *tất cả*:

* không có lệnh nào của chương trình ghi vào nó;
* địa chỉ của nó không bị lấy ra làm giá trị (`lea`, immediate, thanh ghi chứa địa chỉ được truyền
  làm tham số `call`/dùng trong phép tính) — vd. `fread(&elf_header, ...)` ghi gián tiếp;
* không nằm trong vùng `R_*_COPY` (biến của libc như `stdout`, `stderr`, `optarg`, do libc ghi);
* giá trị vừa đọc vào thanh ghi (hoặc bản copy của thanh ghi đó) thực sự đi vào đúng dạng
  `x*(x-1)&1` (`imul` rồi `and`/`test` với 1) hoặc `y<10` (`cmp` với 9/10).

Bản trước chỉ cần "có `imul` hoặc `cmp ..., 0xa` trong 12 lệnh sau khi đọc", nên trên BinKit
`elfedit` đã fold `elf_header`, `stdout`, `stderr`, `optarg`, `_xexit_cleanup` thành 0: `get_file_header`
còn 14/111 dòng và luôn báo lỗi, `fprintf(stderr, ...)` thành `fprintf(NULL, ...)`. Trên 20 binary
BinKit `-O0` (`bcf`, `all`) bộ lọc mới không còn nhận nhầm global nào và vẫn tìm đủ các biến
`x`/`y` được dùng (vd. 66/70 ở `elfedit`; 4 biến còn lại không được tham chiếu).

**Instruction substitution (`sub_simplify.py`).** OLLVM `-sub` thay mỗi phép `add`/`sub`/`and`/`or`/`xor` của IR bằng
một biểu thức tương đương dài hơn: `b + c` → `b - (-c)` hoặc `((b + r) + c) - r` với `r` ngẫu nhiên; `b & c` →
`(b ^ ~c) & b`; `b | c` → `(b & c) | (b ^ c)`; `b ^ c` → `(~b & c) | (b & ~c)`, ... Hex-Rays (kể cả plugin gooMBA của
IDA 9.4) để nguyên phần lớn các biểu thức này, nên pseudocode mà Co2FuLL đưa cho LLM khác hẳn bản clean:

```
sub (IDA):    v5 = (v3 & 0xFFFFFFFFFFFFFF7FLL | ~v3 & 0x80) - 0x557C15224F9674FBLL + 0x557C15224F96747BLL;
sau stage 0:  v5 = (v3 ^ 0x80) - 128;
clean:        v5 = (v3 ^ 0x80) - 128;
```

Ở `-O0`, các lệnh của một mẫu **không** nằm liền nhau: clang nạp hằng một lần ở đầu khối và dùng chung cho nhiều
mẫu (`mov rax, -1`), các mẫu đan xen nhau, và lệnh dùng cuối cùng sửa thẳng thanh ghi (`xor rax, 0xff`). Vì vậy
không so khớp chuỗi lệnh cố định mà làm trên luồng dữ liệu của từng khối:

1. **Đồ thị biểu thức.** Thực thi ký hiệu trên 16 thanh ghi 64-bit. Các lệnh ALU thuần thanh ghi (`mov`, `movabs`,
   `add`, `sub`, `and`, `or`, `xor`, `not`, `neg`, 32 và 64 bit) tạo nút. Mọi lệnh khác (load/store, call, shift, ghi
   8/16 bit, ...) giữ nguyên và sinh lá mới. Các ô spill trên stack (`[rbp-k]` nằm dưới mọi biến bị lấy địa chỉ) được
   theo dõi như thanh ghi, vì clang `-O0` cất giá trị (kể cả hằng của mẫu) vào đó trước một `call`.
2. **Tìm phép toán gốc.** Mỗi nút được tính trên 64 bộ giá trị ngẫu nhiên của các lá, với mật độ bit trộn (1/2, 1/8,
   7/8, 1/32). Quy hoạch động từ dưới lên chọn dạng rẻ nhất `op(b, c)`, với `b`, `c` là nút bên dưới hoặc hằng, cho
   cùng giá trị. Các đẳng thức của OLLVM là chính xác, nên phép toán gốc được tìm ra bất kể mẫu nào đã sinh ra nó.
   Mỗi bước được **z3 chứng minh** trước khi dùng. Chỉ kiểm bằng giá trị ngẫu nhiên là không đủ: OR của vài giá trị
   ngẫu nhiên gần như luôn có bit 31, nên `x ^ 0x80000000` trông giống `x - 0x80000000` trên mọi mẫu.
3. **Viết lại tại chỗ.** Các lệnh chỉ phục vụ giá trị đó bị bỏ. Các lệnh khác trong cửa sổ (không phụ thuộc vị trí)
   được dồn lên, mã mới đặt ở cuối cửa sổ, `nop` lấp phần thừa. Độ dài và địa chỉ của mọi lệnh ngoài cửa sổ không đổi.
   Thanh ghi còn sống sau cửa sổ phải giữ đúng giá trị. Liveness được tính bằng dataflow trên toàn hàm, có đi qua
   bảng nhảy của `switch`. Lời gọi trực tiếp chỉ đọc các tham số mà hàm đích đọc. Ở hàm có dạng `-O0`, một `call` chỉ
   đọc các thanh ghi tham số đã được ghi trong cùng khối.
4. **Kiểm tra bằng unicorn.** Chạy đoạn từ đầu khối đến hết cửa sổ, cả bản cũ lẫn bản mới, trên cùng các trạng thái
   ngẫu nhiên, rồi so thanh ghi còn sống và chuỗi lệnh ghi bộ nhớ. Khác nhau, hoặc không chạy trọn được, thì bỏ chỗ
   viết lại đó.
5. **Dọn dẹp.** Bỏ lệnh ghi vào ô spill không còn ai đọc trong hàm, và lệnh ALU có kết quả không còn ai dùng.

Chỉ viết lại khi phần bị bỏ có dấu vết của OLLVM:

- một phép NOT (`xor -1`, `not`, hằng -1), `neg`, hoặc phép trừ 32-bit từ 0;
- một hằng ngẫu nhiên;
- một giá trị được dùng hai lần (`b` trong `(b ^ ~c) & b`, `r` trong `b + r + c - r`);
- hoặc đủ cả `and`, `or` và `xor`.

Gộp hằng (`add rax, 0x58; add rax, 0x3a`) hay phép trừ con trỏ của clang (`p + (0 - n)`, 64-bit) là mã bình thường,
có y hệt trong bản clean, nên không bị đụng tới.

Bước này nằm trong `unflatten_binary`, chạy sau CFF và BCF (biến thể `all` có cả ba). Mặc định (`--sub-simplify auto`)
nó chỉ chạy khi detect thấy **`sub_pattern`**, tức có ít nhất `SUB_MIN_PATTERNS` = 3 cặp cộng/trừ cùng một hằng ngẫu
nhiên (`movabs r, R` … `add x, r` … `sub x, r`, hoặc `add x, R` … `sub x, R` ở 32-bit). Điều kiện này áp dụng cả khi
có `--force`, nên binary clean không bao giờ bị sửa (RQ6: D vẫn giống hệt B). Báo cáo ghi ở
`stage0_report.json → deobfuscation.unflatten.substitution`: số chỗ viết lại, số lệnh bỏ/thêm, số lệnh ghi stack và
lệnh chết đã xoá, lý do từng lần từ chối. Chỉ hỗ trợ x86-64.

**Danh sách hàm trên binary đã strip.** Co2FuLL làm việc trên binary strip. `binutil.load_binary`
lấy hàm từ symbol *và* từ các FDE trong `.eh_frame` (strip không xoá section này; mỗi FDE cho
đúng địa chỉ + kích thước một hàm, bỏ vùng `.plt*`). Trước đây chỉ dùng symbol: một binary strip vẫn
export vài hàm qua `.dynsym` (BinKit `elfedit`: `error`, `warn`) nên detect/unflattener chỉ thấy 2
hàm → không có tín hiệu CFF/BCF nào, stage 0 bypass binary bị obfuscate. Sau khi sửa, `elfedit -all`
đã strip cho kết quả như bản còn symbol (42 hàm flatten, 39 gỡ hết, 68 opaque global).

**Tham số hàm (Ghidra).** OLLVM giữ nguyên DWARF gốc trong khi viết lại code, nên vị trí tham số
Ghidra lấy từ DWARF có thể sai: hàm bị gắn *custom storage* với calling convention `unknown` (BinKit
`elfedit -bcf`: 15 hàm, vd. `usage(stream=RAX, exit_status=ECX)` thay vì `RDI/ESI`). Khi đó mọi lời
gọi tới hàm đó bị decompile với tham số sai (`usage((FILE *)0x0,0)` thay cho `usage(stderr,1)`).
Script Ghidra đặt lại calling convention mặc định cho các hàm này trước khi decompile (giữ tên/kiểu
tham số); số hàm được sửa ghi ở `stage0_report.json → ghidra.param_storage_reset`. Bước này chạy
cả khi xuất pseudocode "trước xử lý" (`--no-unflatten`) vì đây là lỗi của decompiler, không phải
của obfuscation.

## Khác biệt so với bản thiết kế

| Thiết kế | Hiện thực | Lý do |
|---|---|---|
| `-noanalysis` + `analyzeAll()`, cờ `-analyzeHeadless` | auto-analysis mặc định của headless | `-analyzeHeadless` không phải cờ hợp lệ |
| Script Ghidra dùng f-string | Jython 2.7 | Ghidra chạy `.py` bằng Jython 2.7 |
| `OllvmDeflat.py` (FFRI/ghidra-deobfuscator) | pre-pass riêng `cff_unflatten.py` (hướng 2 trong ghi chú §5.4) | không dùng được script ngoài; pre-pass kiểm thử được độc lập |
| `ql.run()` trên binary tại chỗ | copy vào `rootfs/tmp/` | stub UPX mở `/proc/self/exe`, Qiling yêu cầu file nằm trong rootfs |
| Docker `obfuscator-llvm/obfuscator` | `icyguider/ollvm` (heroims/obfuscator, LLVM 13) | image trong tài liệu không tồn tại trên Docker Hub |
| `test_subject.c`: `return tmp[0]` sau `free` | lưu kết quả trước `free` | use-after-free |
| Thêm signal `bcf_pattern`, `packer_signature`, `sub_pattern` | — | giảm false negative |

## Giới hạn

* Unflattener nhắm OLLVM build `-O0` (state nằm trên stack, x86/x86-64). Build `-O2` (state
  trong thanh ghi), dispatcher dạng jump table, ARM/MIPS → báo `unsupported`/không patch, pipeline
  vẫn chạy và xuất pseudocode gốc. Trên BinKit `elfedit` `-O2`: detector báo `cff_pattern` cho 26
  hàm nhưng unflattener không gỡ được hàm nào — state nằm trong thanh ghi (`ebx`, `r11d`, ...),
  dispatcher là cây `jle/jg`, và ~2/3 cạnh quay về dispatcher gán state bằng một thanh ghi khác
  (`mov ebx, ecx`) mà giá trị được chọn bằng `cmov` từ đầu hàm (điều kiện `if` thật bị LICM kéo
  lên prologue). Hỗ trợ `-O2` cần phân tích data-flow (hoặc làm ở mức P-code/SSA của Ghidra),
  không chỉ đổi stack slot thành thanh ghi.
* Một số hàm `fla` còn 1 khối không giải được (`unresolved_blocks` trong report; BinKit `elfedit`
  `-O0`: 1/42 hàm ở `fla`, 3/42 ở `all`).
* `sub_simplify.py` gỡ khoảng 62–92% số lệnh thừa của `-sub` (mục kết quả bên dưới). Phần còn lại:
  * mẫu mà toán hạng đã bị ghi đè trước vị trí cần đặt mã mới (`leaf not available`), hoặc mã mới không vừa cửa sổ;
  * mẫu vắt qua ranh giới khối, vì mỗi cửa sổ nằm trong một khối;
  * hằng ngẫu nhiên được nạp ngay trước một lời gọi tới hàm ngoài (PLT), vì lời gọi đó bị coi là đọc mọi thanh ghi
    tham số;
  * khác biệt do cấp phát thanh ghi (O-LLVM 4.0.1 so với clang 4.0.0), vốn không gỡ được.
* Các giả định của `sub_simplify.py`, không được z3 hay unicorn kiểm:
  * `ret` chỉ đọc `rdx` khi khối `ret` có ghi `rdx` (giá trị trả về 128 bit được nạp ngay trước `ret`, như clang `-O0`);
  * ở binary dạng `-O0` (≥ 90% hàm có `push rbp; mov rbp, rsp`), một `call` chỉ đọc các thanh ghi tham số được ghi
    trước nó trong cùng khối;
  * không con trỏ nào trỏ tới các ô stack nằm dưới mọi biến bị lấy địa chỉ.

  Chỉ hỗ trợ x86-64. Bước này tốn thời gian: khoảng 7 phút mỗi binary binutils bản `sub`, 22 phút bản `all`; bộ
  nhớ khoảng 1,5–1,7 GB mỗi tiến trình.
* Các biến stack mà `fla` tạo ra (reg2mem) vẫn còn → pseudocode sau xử lý đúng cấu trúc/lời gọi nhưng dài hơn bản
  clean (duplicate_message: 35 dòng so với 10; bản thô 90).
* Ngoài phạm vi (theo §7): function fission/fusion, VM-based (VMProtect/Themida).
* Import recovery, A3 và B3 cần chương trình thực sự chạy tới đoạn code đó. Mặc định stage 0 chạy chương trình **một lần, không
  tham số**, nên binutils chỉ đi tới thông báo usage. A4 (`--run`, `--stdin-file`, `--runs-file`) cho thêm các lần chạy;
  `evaluate_rq56.py --runs` dùng bộ input cố định `""`, `--help`, `--version`, một file đầu vào. Chuỗi chỉ được giải mã với một
  input khác (giá trị tham số cụ thể, nội dung file cụ thể) vẫn bị bỏ sót.
* A4: echo của input chỉ được nhận ra khi nó **chứa** nguyên văn argv hoặc một dòng stdin. Chương trình in ra một **mảnh** của
  input (tách token) thì mảnh đó không bị đánh dấu.
* B2: một chuỗi được giải mã trước entry point (bởi chính loader, vd. relocation kiểu IRELATIVE) không được coi là mới. Byte
  của file được đọc làm input mà trùng chuỗi tĩnh trong section dữ liệu vẫn được giữ (`ffff.` khi `as` đọc chính nó; không
  gắn được vào hàm nào).
* A3 chỉ thấy lời gọi đi ra từ image. Một hàm thư viện được gọi qua thư viện khác (callback, `qsort`) hoặc qua thunk sinh lúc
  chạy ngoài image không được ghi nhận.
* **Bộ lọc chuỗi stack của FLOSS rất chặt** (mốc 2): chuỗi phải được dựng toàn bộ bằng lệnh ghi hằng, bắt đầu ở đầu
  một lệnh ghi, và có NUL được ghi ngay sau. Chuỗi stack thật nhưng **không kết thúc bằng NUL** (được truyền kèm độ dài),
  hoặc được ghép bằng **vòng lặp / XOR**, sẽ bị loại (`stack_bytes_not_constants`). Đây là đánh đổi để có 0 nhiễu
  trên BinKit `-fla`. Chuỗi giải mã trên stack mà được truyền cho một API vẫn được B3 bắt lại (`test_callargs`).
* B3/B4 chỉ hỗ trợ x86/x86-64 (SysV, cdecl). Các trường hợp B3 vẫn sai:
  * **Chuỗi do chương trình biến đổi từ input.** Ví dụ `c++filt` với tham số `_ZN3foo3barEv` in ra `foo::bar()`, nhưng không phải output của `sprintf`, không ghép bằng copy của thư viện, cũng không phải chuỗi con của chuỗi tĩnh.
  * **Bản sao chuyển qua con trỏ.** Chuỗi giải mã vào heap trong hàm A rồi được hàm B dùng sẽ gắn vào B. Ngoại lệ là khi chuỗi
    còn có vị trí toàn cục (`has_global_location`).
  * **Ô stack bị dùng lại.** Một `memcpy` cũ ở cùng địa chỉ có thể làm một chuỗi bị đánh dấu nhầm là `composed`. Lỗi này chỉ làm mất anchor, không thêm nhiễu.
  * **Chuỗi giải mã tình cờ là chuỗi con của một chuỗi tĩnh** sẽ bị đánh dấu `piece`.
* Qiling: `connect()` tới socket `AF_UNIX` trả `ENOENT`. Nếu không, Qiling sẽ dừng với "AF_UNIX path too long" khi đường dẫn
  rootfs dài, như BinKit a2ps. stdout/stderr ảo chịu được `dup`/`fcntl` (BinKit gprof). Trước bản sửa này, 2/10 binary mỗi bộ
  RQ56 dừng ngay trong lúc khởi động.
* Khôi phục bằng Qiling chỉ dành cho Linux ELF x86/x86-64 (A6 bỏ): binary khác cho `unsupported`. Hook Windows
  (`GetProcAddress`) vẫn còn trong `hook_imports.py` nhưng không được pipeline gọi và chưa kiểm thử.

## Test

```bash
cd tests
pytest -q -m "not ghidra and not slow"   # ~20 s: detect, unpack, recover, CFF (+ Qiling)
pytest -q -m "ghidra or slow" -s         # ~1 min trên 16 nhân: FLOSS + Ghidra end-to-end, in bảng §8.3
IDA_PATH=/path/to/idat pytest -q -m ida  # ~1,5 min: IDA + IDA_DG.py + augment_dg + ContextGener + name_imports (tự skip nếu không có IDA)
```

Mốc 3:
- `test_callargs.py`: B3/B4. Gồm bảng `INPUT_ARGS`, phân tích format, các nhãn `generated`, quy tắc của adapter, và Qiling trên
  `test_callargs`/`test_hidden`/`test_writes`. Có thêm hai test: hook trả về chỉ được cài một lần cho mỗi địa chỉ, và quy tắc thành phần
  đường dẫn của `argv_env`. Test IDA so context với bản clean ở cả 3 biến thể ablation.
- `test_name_imports.py`: A5. Đặt tên và gán kiểu, danh sách hàm không đổi, pseudocode hiện tên API, và gần bản clean hơn.

Mốc 4:
- `test_call_targets.py` (A3): `canonical_name` chọn tên chuẩn giữa các bí danh, bản ghi `call_target` bỏ import tĩnh, chỉ giữ slot trong image, cờ tắt của adapter. Qiling trên
  `test_apihash` (đúng `puts`/`getenv`/`printf` ở đúng hàm, `printf` chứ không phải `_IO_printf`, format ẩn truyền vào
  `printf` được B3 giữ, không `atoi`, không lời gọi nội bộ của libc), `test_hidden` (trùng `dlsym`),
  và các mẫu không giấu import. Test IDA so context với bản clean.
- `test_runs.py` (A4): `parse_run`, gộp bản ghi (`runs`, `generated` chỉ khi mọi lần chạy đánh dấu), CLI `--run`/`--stdin-file`,
  Qiling và IDA trên `test_inputs` (một lần chạy không thấy gì; ba lần chạy giữ chuỗi ẩn, đánh dấu echo).
- `test_image_diff.py` (B2): `_pointer_bytes` (con trỏ, con trỏ tcache bị mã hoá); `test_datadup` (`config.ini` giữ, `ABCD` bị
  `inside_scalar_variable` bỏ, không còn `UUUU`); không mất chuỗi nào trên `test_ollvm_sobf`/`test_hidden`; BinKit `as <self>`
  (`slow`, tự skip nếu không có dữ liệu).
- `test_floss_options.py` (C3, A6): cache theo hash (đổi tên vẫn trúng, đổi loại chuỗi thì không), lỗi không bị cache,
  `skipped_size`, đếm theo loại, PE cho `unsupported`. FLOSS thật nằm trong `slow`. Các test dùng thư mục cache tạm cho mỗi phiên.

Mẫu mới mốc 4: `test_apihash.c`, `test_inputs.c`, `test_datadup.c` (mỗi mẫu có bản `-DCLEAN`).

Instruction substitution:
- `test_sub_simplify.py`: các khối dựng bằng keystone theo đúng dạng clang `-O0` + OLLVM sinh ra.
  - **Phải gỡ:** `and` dùng chung hằng -1, `add` với hằng ngẫu nhiên, `(x ^ 0x80) - 0x80`, `or` lồng nhau, phép trừ
    32-bit qua số âm.
  - **Không được đụng tới:** mã clean; cờ còn được đọc sau mẫu (`adc`); giá trị trung gian còn được dùng sau mẫu
    hoặc ở khối sau.
  - Mỗi ca đều chạy khối cũ và khối mới bằng unicorn để so kết quả. Có thêm test liveness qua bảng nhảy và `ret`,
    test hồi quy `cmov`, và kiểm tra rằng bước kiểm bằng unicorn bắt được một phép viết lại sai.
  - Trên BinKit (`slow`): `sub_pattern` bật trên `elfedit` bản `sub`, không bật trên bản clean. `unflatten_binary`
    viết lại bản `sub` và giữ bản clean nguyên từng byte. Test IDA: pseudocode của `byte_get_signed` sau khi viết
    lại có dạng như bản clean.

Mẫu mới (`tests/samples/`): `test_callargs.c` (bản clean build bằng `-DCLEAN`), `test_hidden_clean.c` và `test_writes.c`
(`fwrite`/`write`, từ mẫu thử của tester). Các binary trong
`tests/bin/` được build bằng `gcc -O0` trên máy không có Docker. `build_samples.sh` build chúng bằng `clang` như các mẫu khác.

`test_cff.py::test_opaque_globals_exclude_real_globals_binkit` là regression test cho lỗi BCF ở trên:
chạy trên `Data_advance/selected_10_O0/bcf/binutils-2.30_clang-obfus-bcf_x86_64_O0_elfedit.elf`
(không nằm trong repo; test tự skip nếu thiếu file) và kiểm tra mọi opaque global đều là biến
`x`/`y` của OLLVM. `test_stripped_binary_still_unflattened` strip bản `all` của cùng chương trình
và kiểm tra detect + unflattener vẫn thấy đủ hàm.

Kết quả của lần chạy test được công bố trong [`output/evaluation/`](output/evaluation/)
(bảng tổng hợp: [`evaluation.md`](output/evaluation/evaluation.md); mỗi mẫu có `stage0_report.json`,
`recovered_*.json`, `clean_pseudocode/`, `deobfuscated.bin`). Các output khác trong `output/`
bị git-ignore. Tạo lại: `python evaluate.py` (đường dẫn trong JSON được ghi dạng tương đối).

## Đánh giá trên BinKit (binutils-2.30 `elfedit`, x86-64 `-O0`)

Dữ liệu: `Data_advance/selected_10_O0/` — binary build sẵn của BinKit (Obfus dataset, Obfuscator-LLVM
4.0.1; bản clean từ Normal dataset, clang 4.0.0, còn DWARF/symbol). Mỗi biến thể: *trước* = Ghidra
xuất pseudocode không deobfuscate; *sau* = `run_stage0(..., force=True)`. 48 hàm (bỏ CRT/thunk) được
ghép theo tên với bản clean. "Độ giống" = tỉ lệ khớp chuỗi token (difflib) sau khi chuẩn hoá tên tự
sinh của Ghidra (`local_*`, `uVar*`, `DAT_*`, hằng số); tên hàm gọi, chuỗi, toán tử giữ nguyên.

| Biến thể | Số dòng ×clean | `while(true)` ×clean | Hằng state CFF ×clean | Tham chiếu `x`/`y` | Độ giống TB | Hàm ≥ 0.8 |
|---|---|---|---|---|---|---|
| sub | 1.01 → 1.01 | 1.00 → 1.00 | 1.13 → 1.13 | 0 → 0 | 0.978 → 0.978 | 96% → 96% |
| bcf | 1.76 → 1.12 | 2.50 → 1.00 | 4.94 → 1.00 | 839 → 0 | 0.649 → 0.881 | 27% → 75% |
| fla | 2.54 → 1.13 | 60.0 → 1.50 | 23.3 → 1.29 | 0 → 0 | 0.498 → 0.895 | 12% → 83% |
| all | 5.56 → 1.37 | 95.8 → 1.50 | 52.6 → 0.87 | 1523 → 0 | 0.315 → 0.787 | 12% → 60% |

* `sub`: bảng này đo **trước** khi có `sub_simplify.py`. Decompiler của Ghidra đã tự rút gọn gần hết ở `-O0`,
  nhưng Hex-Rays (IDA, công cụ Co2FuLL dùng) thì không; xem mục ngay dưới.
* `fla`: 42 hàm bị flatten được phát hiện, 41 gỡ hoàn toàn (673 patch).
* Độ giống token là heuristic: không chứng minh tương đương ngữ nghĩa và không bắt được lỗi
  sai tham số/hằng số — hai lỗi ở mục "Cách deobfuscate hoạt động" (BCF fold nhầm global, tham số
  hàm sai) đều được tìm ra bằng cách đọc pseudocode, không phải từ con số này.
* Cùng chương trình ở `-O2` (đo *trước* khi sửa hai lỗi trên, chưa chạy lại): `bcf` 0.678 → 0.868,
  còn `fla`/`all` gần như không đổi (0.43 → 0.43, 0.29 → 0.32) do giới hạn unflattener ở trên.

### Instruction substitution (`sub_simplify.py`) trên BinKit RQ56

`Data_RQ5_RQ6/A/sub`, mỗi binary chạy qua `unflatten_binary`. Các hàm có trong bản clean `B` được ghép theo tên lấy
từ ground truth.

- **Lệnh thừa:** số lệnh (không tính `nop`) vượt so với bản clean; con số trong bảng là phần đã gỡ được.
- **Độ giống:** tỉ lệ khớp của difflib, trung bình theo hàm. Với lệnh máy, thanh ghi và địa chỉ được chuẩn hoá trước
  khi so. Với pseudocode IDA (Hex-Rays 9.4, có gooMBA), tên tự sinh `v1`/`a1`/`sub_…` được chuẩn hoá.

| Chương trình | Hàm | Lệnh thừa: A → sau | Đã gỡ | Độ giống lệnh máy | Độ giống pseudocode | Hàm pseudocode giống hệt clean |
|---|---|---|---|---|---|---|
| fixnt | 36 | 186 → 15 | 92% | 0,983 → 0,993 | 0,998 → 0,998 | 31 → 32 |
| elfedit | 48 | 1.033 → 223 | 78% | 0,910 → 0,956 | 0,942 → **0,994** | 27 → 40 |
| a2ps | 923 | 6.075 → 2.295 | 62% | 0,955 → 0,971 | 0,988 → 0,991 | 730 → 770 |
| nm | 2.003 | 63.812 → 20.699 | 68% | 0,881 → 0,923 | 0,940 → **0,981** | 1.089 → 1.387 |
| addr2line, ar, as, c++filt, gprof, objcopy | 1.968–2.752 | — | 65–68% | 0,88 → 0,92 | — | — |

- Pseudocode của `byte_get_signed` (elfedit): bản `sub` là
  `(v3 & 0xFFFFFFFFFFFFFF7FLL | ~v3 & 0x80) - 0x557C15224F9674FBLL + 0x557C15224F96747BLL`; sau khi viết lại là
  `(v3 ^ 0x80) - 128`, giống hệt bản clean.
- Hành vi chương trình không đổi: `nm`, `c++filt`, `objcopy`, `ar`, `addr2line`, `elfedit`, `as`, `a2ps`, `fixnt`, cả bản
  `sub` lẫn `all`, chạy bản gốc và bản đã viết lại trên 33 bộ tham số. Kết quả là 66/66 lần giống nhau về mã thoát,
  stdout, stderr và file đầu ra. Bộ tham số gồm demangle, liệt kê symbol, `objcopy -O binary`/`--strip-all`, tạo thư
  viện `ar`, sửa header bằng `elfedit`, assemble một file `.s`, và PostScript của `a2ps` (bỏ dòng ngày giờ). Lần kiểm
  này đã bắt được một lỗi: bước dọn lệnh chết xoá `mov ecx, 0x19` đứng trước `cmovne ecx, edx`, làm `c++filt -n` không
  demangle được. Lỗi đã được sửa, có test hồi quy, và từ đó bước dọn lệnh chết cũng phải qua unicorn.

**Biến thể `all`** (CFF + BCF + sub). So với bản C hiện có (đã gỡ CFF và BCF, chưa gỡ sub):

| Chương trình | Độ giống pseudocode với clean: A → C hiện có → C + sub | Hàm giống hệt clean | Hàm có độ giống ≥ 0,8 |
|---|---|---|---|
| elfedit | 0,264 → 0,788 → **0,804** | 5 → 21 → 21 | 10% → 60% |
| fixnt | 0,380 → 0,816 → 0,818 | 10 → 16 → 16 | 28% → 67% |
| nm | 0,288 → 0,737 → **0,767** | 210 → 508 → 588 / 1.988 | 13% → 59% |

Ở `all`, phần lớn khác biệt còn lại đến từ CFF và BCF (biến stack do reg2mem, khối chết), không phải từ sub. Số lệnh
máy của `all` không dùng làm chỉ số được, vì phép quét tuyến tính đếm cả khối giả của BCF và dispatcher của CFF vẫn
còn trong file. Thời gian: 17 giây (`elfedit`) đến 29 phút (`as`) mỗi binary, chạy 6 tiến trình song song trên máy
16 nhân.
- Bản clean: `sub_pattern` = 0 trên cả 10 binary, nên bước này không chạy. Nếu ép chạy (`--sub-simplify on`), bộ lọc
  dấu vết OLLVM giữ nguyên `elfedit` và `fixnt` bản clean, nhưng vẫn viết lại một ít mã clean có cùng dạng (`a2ps`:
  2 chỗ; `c++filt`: 59 chỗ, chủ yếu các phép NOT và căn lề của zlib/libiberty). Đó là lý do bước này chỉ chạy khi detect
  thấy `sub_pattern`.
