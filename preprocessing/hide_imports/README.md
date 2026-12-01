# hide_imports — tạo biến thể "giấu import" từ cùng source BinKit

OLLVM (`sub`/`bcf`/`fla`/`all`) **không giấu import**: mọi binary trong
`Data_RQ5_RQ6` vẫn giữ nguyên bảng symbol động và tên API dạng chữ thường
(`recovered_apis = 0` ở cả 50 binary). Công cụ này sinh một biến thể **giấu
import** trên **cùng source BinKit, chỉ khác ở lúc compile** — không cần
LLVM pass, dùng đúng compiler mà BinKit đang dùng.

## Cơ chế

`gen_hide_header.py` sinh một header để **force-include**. Mỗi lời gọi tới một
hàm libc trong danh sách (vd `malloc(n)`) bị macro đổi thành một wrapper nhỏ;
wrapper lần đầu được gọi sẽ **giải mã tên API (XOR)** rồi phân giải bằng
`dlsym(RTLD_DEFAULT, name)`. Kết quả:

* `nm -D` không còn liệt kê các hàm bị giấu (chỉ còn `dlsym`);
* `strings` không thấy tên API (lưu dạng XOR);
* **stage 0 khôi phục lại được**: `preprocessing/qiling_scripts/hook_imports.py`
  hook `dlsym`, đọc tên đã giải mã tại chỗ gọi → ghi vào
  `recovered_imports.json` / `recovered_anchors.json` (source `dlsym`).

Đây là bản tổng quát hoá của mẫu viết tay
`preprocessing/tests/samples/test_hidden.c`, áp dụng được cho chương trình thật
lúc build.

## Dùng

```bash
# 1. Sinh header (bộ hàm mặc định, an toàn)
python3 gen_hide_header.py > hide_imports.h

# chọn danh sách riêng / đổi khoá XOR:
python3 gen_hide_header.py --funcs malloc,free,strlen,strcmp,memcpy > hide_imports.h
python3 gen_hide_header.py --key 0x3c > hide_imports.h
python3 gen_hide_header.py --list          # xem các hàm đã biết signature
```

Ghép vào build BinKit (autotools: a2ps, binutils) — chỉ thêm cờ, giữ nguyên
compiler và source:

```bash
export CC=clang                                   # compiler BinKit vẫn dùng
export CFLAGS="-O0 -fno-builtin -include /abs/path/hide_imports.h"
export LDFLAGS="-ldl"
./configure --host=x86_64-... && make
# rồi strip --strip-all như các tập A/B, đặt tên theo quy ước Co2FuLL
```

**Bắt buộc có `-fno-builtin`.** Nếu không, compiler tự sinh lời gọi `strlen`,
`memcpy`... của riêng nó (không qua macro) và chúng vẫn lộ ra làm import.

## Giới hạn (có chủ đích)

* **Hàm variadic** (`printf`, `fprintf`, `snprintf`, ...) không forward được qua
  con trỏ cố định signature → **không** nằm trong danh sách; để nguyên làm
  import bình thường, hoặc tự giấu bản `v*` (`vprintf`...).
* Chỉ giấu được hàm có signature khai báo sẵn trong `SIGS` (xem đầu file
  `gen_hide_header.py`); thêm hàm mới thì thêm một dòng vào `SIGS`.
* Macro có thể đụng một định danh cục bộ trùng tên (một field struct tên
  `free`...). Nếu một chương trình build lỗi vì vậy, bỏ tên đó khỏi `--funcs`
  cho riêng chương trình đó.

## Kiểm chứng nhanh

```bash
nm -D <bin> | grep ' U '          # các hàm bị giấu phải biến mất, chỉ còn dlsym
strings <bin> | grep -w malloc    # không thấy
# chạy stage 0 rồi xem recovered_imports.json: phải liệt kê lại các hàm đó
```

## Lưu ý thiết kế thí nghiệm

Để khác biệt chỉ đến từ việc giấu import (không lẫn khác biệt compiler), build
bản clean đối chứng bằng **cùng compiler/cùng cờ nhưng không có** `-include
hide_imports.h`. Có thể kết hợp với mã hoá chuỗi (heroims `-sobf`) để có biến
thể "giấu import + mã hoá chuỗi".
