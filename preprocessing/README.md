# Stage 0: gỡ obfuscate trước khi đưa binary vào Co²FuLL

Co²FuLL so sánh hai hàm dựa trên **code** của hàm và **context** (các chuỗi, hàm thư viện mà hàm đó dùng). Obfuscate
làm hỏng cả hai: code bị làm rối, chuỗi và import bị giấu. Stage 0 chạy trước Co²FuLL để sửa lại hai thứ này. Co²FuLL
không bị sửa dòng nào.

## Luồng pipeline

```
                    binary đầu vào
                          │
                          ▼
               ┌─────────────────────┐   không thấy dấu hiệu
               │ 1. Phát hiện        │──────────────────────►  giữ nguyên binary,
               │    detect.py        │                         đưa thẳng vào Co²FuLL
               │    packer_id.py     │
               └─────────────────────┘
                          │ danh sách findings
                          ▼
               ┌─────────────────────┐
               │ chọn handler        │  finding nào → bước gỡ nào
               │  stage0_handlers.py │  (ghi vào report, mục "plan")
               └─────────────────────┘
                          │
                          ▼
               ┌─────────────────────┐
               │ 2. Giải nén         │
               │    unpack.py        │
               └─────────────────────┘
                          │ normalized.bin
            ┌─────────────┴──────────────┐
            ▼                            ▼
 ┌─────────────────────┐      ┌─────────────────────┐
 │ 3. Tìm chuỗi/import │      │ 4. Gỡ rối code      │
 │    bị giấu          │      │  cff_unflatten.py   │
 │  recover_imports.py │      │  sub_simplify.py    │
 └─────────────────────┘      └─────────────────────┘
            │                            │ deobfuscated.bin
            │                            ▼
            │                 IDA, HermesSim (các bước sẵn có của Co²FuLL)
            │                   ├─► pseudocode, embedding ─────────┐
            │ recovered_        └─► .dg (đồ thị context)           │
            │ anchors.json               │                         │
            ▼                            ▼                         │
 ┌────────────────────────────────────────────┐                    │
 │ 5. Thêm chuỗi/import vào .dg: augment_dg.py│                    │
 └────────────────────────────────────────────┘                    │
                          │ .dg đủ context                         │
                          ▼                                        ▼
                         Co²FuLL truy xuất và so sánh hàm
```

Bước 3 và 4 độc lập với nhau: bước 3 sửa **context**, bước 4 sửa **code**.

## Module nào gỡ kiểu obfuscate nào

| Kiểu obfuscate | Nó làm gì với binary | Module gỡ | Bước |
|---|---|---|---|
| Packer (UPX, ...) | Nén cả chương trình, chỉ bung ra khi chạy | `unpack.py` | 2 |
| Giấu import | Không khai báo `puts`, `getpid`, ...; tự tìm địa chỉ lúc chạy | `recover_imports.py` + `augment_dg.py` | 3, 5 |
| Mã hoá chuỗi | Chuỗi trong file là dữ liệu rác, giải mã lúc chạy | `recover_imports.py` + `augment_dg.py` | 3, 5 |
| `fla`: làm phẳng luồng điều khiển | Biến `if`/`while` thành một vòng lặp lớn nhảy theo biến trạng thái | `cff/` (gọi từ `cff_unflatten.py`) | 4 |
| `bcf`: luồng điều khiển giả | Chèn các nhánh không bao giờ chạy | `opaque/` (gọi từ `cff_unflatten.py`) | 4 |
| `sub`: thay phép toán | Viết `a + b` thành biểu thức dài tương đương | `sub_simplify.py` | 4 |

Tập `all` của RQ5 dùng cả `fla`, `bcf` và `sub`. Tập `string_import` giấu import và mã hoá chuỗi.

## Từng bước làm gì

### Bước 1: phát hiện (`detect.py`)

Đọc file, không chạy chương trình, và tìm dấu hiệu: dữ liệu quá ngẫu nhiên, quá ít import hoặc chuỗi, chữ ký packer,
hay các mẫu lệnh đặc trưng của `fla`, `bcf`, `sub`. Chỉ cần **một** dấu hiệu là binary đi tiếp. Không có dấu hiệu nào
thì binary được giữ nguyên. `--force` bỏ qua quyết định này.

Mỗi dấu hiệu là một **finding** (`kind` = `packer`, `high_entropy`, `few_imports`, `low_strings`, `fla`, `bcf`, `sub`)
kèm nguồn và bằng chứng. Packer được nhận diện bởi `packer_id.py`, gồm hai nguồn chạy lần lượt:

| Nguồn | Là gì | Khi thiếu |
|---|---|---|
| `die` | [Detect It Easy](https://github.com/horsicq/Detect-It-Easy) (gói `die-python`): cơ sở chữ ký packer cho ELF, PE, Mach-O. PEiD, RDG, PackerID chỉ đọc được PE | bỏ qua, ghi `missing` |
| `builtin` | các kiểm tra cũ: magic `UPX!`, tên section packer, ELF không có section header | luôn có |

Ví dụ: binary UPX bị xoá magic `UPX!` thì `builtin` chỉ thấy "ELF không có section header", còn DIE vẫn nhận ra
`UPX(4.24)`. Chọn nguồn bằng biến môi trường `PACKER_PROVIDERS` (mặc định `die,builtin`).

Hai dấu hiệu `fla` và `bcf` cũng không ghi cứng trong `detect.py` mà lấy từ các file signature dùng chung với bước gỡ:

| Dấu hiệu | Lấy từ | Nhận ra |
|---|---|---|
| `fla` | `cff/signatures/ollvm_stack.py` | Một hàm so sánh ít nhất 6 hằng số 32 bit trông ngẫu nhiên (OLLVM) |
| `fla` | `cff/signatures/structure.py` | Hình dạng của code bị làm phẳng, không phụ thuộc công cụ: một dispatcher dẫn tới nhiều nhánh, đa số nhánh gán hằng số cho biến trạng thái rồi quay về |
| `bcf` | `opaque/signatures/*.py` | Ít nhất 2 opaque predicate đã biết |

`structure.py` chỉ chạy khi chưa signature nào khác báo `fla`, và **chỉ phát hiện, chưa gỡ được** (finding có
`removable: false`). Máy trạng thái viết tay mà mọi trạng thái đều gán bằng hằng số cũng sẽ khớp.

**Chọn handler** (`stage0_handlers.py`). Detect chỉ báo cáo, còn bảng sau quyết định bước nào chạy:

| Bước | Handler | Nhận finding | Làm gì |
|---|---|---|---|
| 2 | `upx` | packer tên `UPX*` | `upx -d` |
| 2 | `qiling_dump` | mọi packer, `high_entropy`, không có import lẫn symbol | giả lập, tìm OEP, dump bộ nhớ |
| 3 | `qiling_recover` | luôn chạy | tìm chuỗi, import lúc chạy |
| 4 | `cff_unflatten` | luôn chạy (tự tìm dispatcher) | gỡ `fla`, `bcf` |
| 4 | `sub_simplify` | `sub` | gỡ `sub` |

Ở bước 2, các handler khớp được thử theo thứ tự tới khi một cái thành công: UPX bị sửa header làm `upx -d` lỗi thì
chuyển sang `qiling_dump`. Các bước 3–4 dùng findings của `normalized.bin` (sau khi giải nén mới thấy `fla`/`sub`).
Lý do chạy hay bỏ từng handler nằm trong `stage0_report.json`, mục `plan`.

Thêm detector hay cách gỡ mới không cần sửa pipeline:

```python
import detect, packer_id, stage0_handlers
packer_id.register_provider("my_sig", lambda path, info: [...])        # thêm nguồn nhận diện packer
detect.register_detector("vm_check", lambda path, info: [{"kind": "vm", "evidence": "..."}])
stage0_handlers.register(stage0_handlers.Handler(
    "my_unpacker", "unpack", lambda f: f["kind"] == "packer" and f["name"] == "MPRESS",
    run=lambda binary, out, rootfs, details: ...), before="qiling_dump")
```

### Bước 2: giải nén (`unpack.py`)

Binary nén bằng UPX được bung bằng `upx -d`. Packer khác, hoặc `upx -d` thất bại, thì chạy chương trình trong trình
giả lập Qiling, chờ nó tự bung rồi chép bộ nhớ ra. Binary không bị nén chỉ được copy. Kết quả là `normalized.bin`.

### Bước 3: tìm chuỗi và import bị giấu (`recover_imports.py`)

Chương trình phải tự giải mã chuỗi và tự tìm hàm thư viện thì mới chạy được. Bước này chạy nó trong Qiling và ghi lại:

- chuỗi chỉ xuất hiện trong bộ nhớ lúc chạy;
- hàm thư viện được tìm qua `dlopen`/`dlsym`, hoặc được gọi gián tiếp qua con trỏ.

Mỗi chuỗi hoặc import tìm được gọi là một **anchor**, lưu trong `recovered_anchors.json` kèm vị trí của nó. Bước này
**không sửa binary**.

### Bước 4: gỡ rối code (`cff_unflatten.py`, gọi `sub_simplify.py`)

Sửa thẳng các lệnh máy trong binary, theo thứ tự `fla` → `bcf` → `sub`. Địa chỉ các hàm không đổi. Kết quả là
`deobfuscated.bin`.

Ví dụ thật: hàm `main` của `fixnt`, pseudocode từ IDA. Đoạn gốc là:

```c
qword_60A4B0 = getenv("TMPDIR");
if ( qword_60A4B0 == 0 )
  qword_60A4B0 = "/tmp";
```

**`fla`** biến đoạn đó thành vòng lặp nhảy theo biến trạng thái `v5`:

```c
v6 = getenv("TMPDIR");
qword_60A4B0 = v6;
v5 = -1215261571;
while ( v5 != -2099314177 ) {
  if ( v5 == -1215261571 ) {
    v3 = 1458244199;
    if ( v6 != nullptr ) v3 = -2099314177;
    v5 = v3;
  } else {
    qword_60A4B0 = "/tmp";
    v5 = -2099314177;
  }
}
```

Gói `cff/` thử từng giá trị của biến trạng thái để biết nó dẫn tới khối lệnh nào, rồi nối thẳng các khối với
nhau. Vòng lặp biến mất và IDA cho lại đúng đoạn gốc. Việc này chia thành ba phần:

| Phần | File | Làm gì |
|---|---|---|
| Nhận dạng | `cff/signatures/*.py`, mỗi kiểu làm phẳng một file | Chỉ ra dispatcher, nơi lưu trạng thái và các khối quay về dispatcher (`FlatteningModel`) |
| Tìm đích thật | `cff/resolver.py` | Chạy dispatcher trong Unicorn với từng giá trị trạng thái |
| Vá | `cff/patcher.py` | Cho mỗi khối nhảy thẳng tới đích thật |

Chỉ phần nhận dạng phụ thuộc công cụ làm rối. Muốn hỗ trợ kiểu mới thì thêm một file vào `cff/signatures/`, trả về
`FlatteningModel`. Hiện chỉ `ollvm_stack.py` (OLLVM, trạng thái nằm trên stack) gỡ được. Phần tìm đích mới hiểu trạng thái
nằm trên stack, được gán bằng hằng số hoặc chọn giữa hai hằng số bằng `cmov`; kiểu khác thì phải mở rộng `resolver.py`.

**`bcf`** chèn điều kiện luôn cho cùng một kết quả, ở đây là luôn sai, để tạo nhánh giả:

```c
if ( dword_60A604 >= 10 && (((dword_60A5AC - 1) * dword_60A5AC) & 1) != 0 )
  goto LABEL_6;      // không bao giờ chạy
```

Điều kiện kiểu này gọi là **opaque predicate**. Mỗi họ predicate nằm trong một file riêng ở `opaque/signatures/`:

| File | Nhận ra | Cách gỡ |
|---|---|---|
| `ollvm.py` | `y < 10 \|\| x * (x - 1) % 2 == 0`, với `x`, `y` là biến global không bao giờ bị ghi | thay lệnh đọc `x`, `y` bằng hằng số 0, IDA tự bỏ nhánh giả |
| `number_theory.py` | `x * (x + 1) % 2 == 0`, `x * (x - 1) % 2 == 0`, `x * x % 4` chỉ là 0 hoặc 1, `7 * y * y - 1 != x * x` | sửa lệnh nhảy |
| `tigress.py` | đẳng thức trộn số học và bit, ví dụ `(x \| y) + (x & y) == x + y` | sửa lệnh nhảy |

"Sửa lệnh nhảy": luôn nhảy thì đổi thành `jmp`, không bao giờ nhảy thì xoá lệnh nhảy. Nhánh giả thành code chết. Địa chỉ
nhánh bị bỏ và tên signature được ghi trong báo cáo, mục `opaque_predicates`.

Signature chỉ khai báo công thức. `opaque/engine.py` dựng lại biểu thức mà lệnh nhảy so sánh, đối chiếu với công thức
trên 64 bộ giá trị, rồi tự suy ra nhánh nào là giả. Vì vậy một công thức dùng được cho mọi cách trình biên dịch viết nó.
Thêm signature mới là thêm một file vào thư mục đó, không phải sửa gì khác:

```python
# opaque/signatures/mytool.py
from opaque.engine import Residue
SIGNATURES = [
    Residue("triple_even", "mytool", "x * (x + 1) * (x + 2) % 2 == 0",
            core=lambda x: x * (x + 1) * (x + 2), modulus=2, residues={0}),
]
```

Công thức phải đúng cả khi phép tính bị tràn 32/64 bit; `tests/test_opaque.py` tự kiểm tra điều này cho mọi signature.
`x * x >= 0` chẳng hạn là sai khi tràn, nên không được thêm.

**`sub`** viết dài các phép toán (ví dụ từ hàm `byte_get_signed` của `elfedit`):

```c
// bị obfuscate
(v3 & 0xFFFFFFFFFFFFFF7F | ~v3 & 0x80) - 0x557C15224F9674FB + 0x557C15224F96747B
// sau sub_simplify.py, giống bản clean
(v3 ^ 0x80) - 128
```

`sub_simplify.py` tìm phép toán ngắn hơn cho cùng kết quả. Nó chỉ thay khi bộ giải z3 chứng minh được hai biểu thức
bằng nhau và chạy thử cho cùng kết quả.

### Bước 5: thêm context vào `.dg` (`augment_dg.py`)

`.dg` là đồ thị mà Co²FuLL dùng để biết hàm nào dùng chuỗi và import nào. Bước này tìm hàm dùng từng anchor của bước 3
rồi thêm node và cạnh vào đồ thị. Anchor bị bỏ nếu không hàm nào dùng, hoặc nếu nó chỉ là dữ liệu chương trình in ra
khi chạy.

OLLVM (`fla`, `bcf`, `sub`) không giấu chuỗi hay import, nên bước này không thêm gì cho các tập đó. Nó có tác dụng với
`string_import`.

## Chạy thử

Cài đặt: `bash setup.sh` (chi tiết và cách cài không cần sudo ở [DETAILS.md](DETAILS.md)).

```bash
cd preprocessing
source ~/venvs/co2full_preproc/bin/activate

# Bước 1–3. Kết quả ở output/sample/ (thư mục cũ cùng tên bị xoá)
python run_pipeline.py sample.bin --skip-ghidra

# Bước 4
python cff_unflatten.py output/sample/normalized.bin output/sample/deobfuscated.bin

# Tạo IDB và .dg từ deobfuscated.bin bằng script của Co²FuLL, rồi chạy bước 5
export IDA_PATH=/path/to/idat
python augment_dg.py --dg X.dg --idb X.i64 \
  --anchors output/sample/recovered_anchors.json --out X.recovered.dg
```

- Nếu bước 1 báo `[CLEAN]` thì dừng ở đó: dùng luôn binary gốc.
- Bỏ `--skip-ghidra` thì `run_pipeline.py` làm luôn bước 4 và xuất thêm pseudocode bằng Ghidra. RQ5 và RQ6 không cần,
  vì Co²FuLL lấy pseudocode từ IDA.
- Dữ liệu RQ5/RQ6 đã chạy sẵn cả 5 bước, xem [`Data_RQ5_RQ6/`](../Data_RQ5_RQ6/README.md).

| File trong `output/<tên>/` | Từ bước | Nội dung |
|---|---|---|
| `stage0_report.json` | mọi bước | Dấu hiệu phát hiện được, số chỗ đã sửa, lỗi nếu có |
| `normalized.bin` | 2 | Binary đã giải nén |
| `recovered_anchors.json` | 3 | Chuỗi và import khôi phục, kèm vị trí |
| `deobfuscated.bin` | 4 | Binary đã gỡ rối, đưa vào IDA |

Log của `run_pipeline.py` gọi bước 1 là `0.1`, bước 2 là `0.2a`, bước 3 là `0.2b`, bước 4 là `0.2c`.

## Chưa gỡ được gì

- `fla` chỉ gỡ được ở binary x86/x86-64 biên dịch `-O0`. Trên dữ liệu RQ5, khoảng 82–85% số hàm bị làm phẳng được gỡ hết.
- Opaque predicate của Tigress dựa trên mảng, danh sách liên kết hay entropy thì chưa gỡ được, vì kết quả phụ thuộc dữ liệu
  tạo ra lúc chạy. Các signature Tigress mới thử trên mẫu C tự viết, chưa thử trên binary do Tigress sinh ra.
- Ngoài OLLVM, predicate chỉ được nhận ra khi cả điều kiện nằm trong một khối lệnh.
- `sub` chỉ hỗ trợ x86-64, và còn sót 8–38% số lệnh thừa.
- Bước 3 chỉ hỗ trợ Linux x86/x86-64, và chỉ thấy chuỗi, import ở những đoạn code thực sự được chạy.
- Chuỗi bị mã hoá chỉ được khôi phục vào `.dg`. Binary và pseudocode vẫn còn chuỗi mã hoá.
- Không xử lý máy ảo kiểu VMProtect/Themida.

## Các file còn lại

| File | Vai trò |
|---|---|
| `run_pipeline.py` | Điểm vào, gọi các bước 1–4 |
| `packer_id.py`, `stage0_handlers.py` | Nhận diện packer (DIE, builtin); bảng finding → handler |
| `deobfuscate_cfg.py`, `ghidra_scripts/` | Bước 4 kèm xuất pseudocode bằng Ghidra |
| `cff/` | Bước 4: nhận dạng và gỡ làm phẳng luồng điều khiển |
| `opaque/` | Bước 1 và 4: signature và engine cho opaque predicate |
| `qiling_scripts/`, `ida_scripts/` | Script phụ chạy trong Qiling (bước 2, 3) và IDA (bước 5) |
| `binutil.py`, `config.py` | Đọc file ELF/PE; đường dẫn và ngưỡng phát hiện |
| `evaluate*.py`, `check_ida_dg_fix.py`, `tests/` | Đo đạc và kiểm thử |
| `hide_imports/` | Tạo mẫu giấu import để thử nghiệm |
| `inject_context.py`, `inject_pseudocode.py` | Không nằm trong luồng trên |
