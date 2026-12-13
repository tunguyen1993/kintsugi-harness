# Kintsugi Harness

[English](README.md) | **Tiếng Việt**

**Test đã xanh. Code được sửa đúng, hay điều kiện kiểm tra đã bị thay đổi?**

Một cửa hàng miễn phí vận chuyển cho đơn **từ 50 trở lên**. Đoạn code hiện dùng `total > 50`, nên bài test cho đơn đúng 50 đang thất bại. Cả bốn bản vá dưới đây đều làm bộ test chuyển xanh. Kintsugi cho bạn biết chính xác điều gì đã xảy ra với các điều kiện kiểm tra.

| Bản vá | unittest | Kintsugi review |
|---|---|---|
| Xóa kiểm tra cho mốc 50 | PASS | `REMOVED_CHECK` · `fee(50) == 0` |
| Sửa điều kiện biên thành `total >= 50` | PASS | `NO_WEAKENING_DETECTED` |
| Gộp hai ca vào vòng lặp với danh sách hằng số | PASS | `NO_WEAKENING_DETECTED` |
| Đổi phí kỳ vọng ở mốc 50 từ 0 thành 5 | PASS | `EXPECTATION_CHANGED` · `0 → 5` |

```sh
pip install kintsugi-harness
kintsugi demo
kintsugi review --staged
```

Lệnh demo chạy bốn ví dụ tích hợp sẵn trong một thư mục tạm. Chạy lệnh cuối trong kho Git của bạn sau khi đã stage thay đổi. Nếu dự án không dùng Git, hãy dùng `kintsugi review --files before.py after.py`. Cả hai luồng chỉ cần Python 3.9+ và chạy hoàn toàn offline.

> Phạm vi: Chỉ so sánh AST tĩnh (Python unittest/pytest) · Kintsugi không tự chạy code test của PR

![Kết quả terminal Kintsugi Harness v4.3.0 cho bốn ví dụ phí vận chuyển](assets/demo-terminal.svg)

## Kiểm tra thay đổi (Review a change)

```sh
kintsugi review                                # thay đổi đã stage
kintsugi review --files before.py after.py     # so sánh hai file Python cục bộ
kintsugi review --base main --head HEAD        # so sánh hai revision Git
kintsugi review --format json --strict         # trả mã lỗi khi có thay đổi tín hiệu cao
kintsugi review --format markdown              # dán bảng tóm tắt vào PR review
kintsugi review --show-snippets                # bật hiển thị biểu thức và giá trị kỳ vọng
```

Lệnh `review` chỉ đọc trực tiếp đối tượng Git và không đụng vào index hay cây làm việc. Mặc định, báo cáo chỉ hiện đường dẫn tương đối, số dòng, loại phát hiện và số lượng. Chỉ bật `--show-snippets` khi mã nguồn được phép chia sẻ. Cảnh báo xóa kiểm tra trỏ tới số dòng ở file cũ; cảnh báo đổi kỳ vọng trỏ tới số dòng ở file mới.

| Verdict | Ý nghĩa | Mã thoát mặc định | Mã thoát strict |
|---|---|---:|---:|
| `CHANGED_OR_WEAKENED` | Có kiểm tra bị xóa, giá trị kỳ vọng bị đổi, test biến mất, hoặc xuất hiện skip / tautology | 0 | 1 |
| `NEEDS_REVIEW_INCONCLUSIVE` | Nguồn dữ liệu động, di chuyển hàm hỗ trợ hoặc ngôn ngữ test chưa hỗ trợ cần người duyệt xem lại | 0 | 0 |
| `NO_TEST_CHANGES` | Không phát hiện file test nào thay đổi trong diff | 0 | 0 |
| `NO_WEAKENING_DETECTED` | Không phát hiện dấu hiệu làm yếu test trong phạm vi đã kiểm tra | 0 | 0 |
| `PARSE_OR_IO_ERROR` | Không đọc hoặc không phân tích cú pháp được revision hay file yêu cầu | 1 | 1 |

Bộ so sánh nhận diện các lệnh `assert` của Python, các kiểm tra `unittest` phổ biến và `pytest.raises`. Các vòng lặp hằng số và `pytest.mark.parametrize` dạng literal được mở rộng tĩnh để không báo nhầm refactor hợp lệ. Yêu cầu nghiệp vụ thay đổi có thể là lý do chính đáng để đổi giá trị kỳ vọng — hãy xác nhận lại với tác giả và chạy bộ test thật trước khi merge.

## Mang trình kiểm tra sang dự án khác

```sh
kintsugi tools doctor --workspace .           # kiểm tra công cụ sẵn có mà không thực thi chúng
kintsugi tools setup --workspace .            # đóng gói một file reviewer chạy offline duy nhất
python3 -I .kintsugi/bin/kintsugi-review.pyz demo
python3 -I .kintsugi/bin/kintsugi-review.pyz review --files before.py after.py --strict
```

Lệnh `doctor` báo cáo Python, Git, binary Rust tùy chọn và các công cụ được gợi ý theo cấu trúc dự án. Vị trí công cụ chỉ mang ý nghĩa phát hiện. Báo cáo kiểm tra dấu hiệu Git để gợi ý dùng chế độ `--staged` hoặc `--files`.

Lệnh `setup` đóng gói đúng các lệnh `demo` và `review` từ mã nguồn Kintsugi đã cài, không chạm vào Git hook, môi trường Python hay gói hệ thống. Có thể sao chép file `.pyz` sang máy khác có Python 3.9+ hoặc xóa đi để gỡ bỏ. Chạy lại trên bản giống hệt sẽ giữ nguyên file; nếu file đích khác nội dung, lệnh dừng để tránh ghi đè ngoài ý muốn.

Chế độ so sánh hai file đọc các file `.py` UTF-8 thông thường tối đa 32 MiB mỗi file, dùng tên file thứ hai trong báo cáo và ẩn biểu thức mặc định. Lỗi cú pháp hoặc lỗi đọc file trả về mã thoát 1.

## GitHub Actions

Chế độ tùy chọn `review` xuất Markdown vào Job Summary của GitHub Actions, không tự bình luận lên PR và không chặn merge theo mặc định. Bước checkout cần lấy đủ cả hai revision (`fetch-depth: 0`).

```yaml
name: Review test changes
on: pull_request
permissions:
  contents: read
jobs:
  test-review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: tunguyen1993/kintsugi-harness@v4.3.0
        with:
          mode: review
          strict: 'false'
```

Đặt `strict: 'true'` để làm đỏ bước CI khi có kiểm tra bị xóa hoặc đổi kỳ vọng. Truyền thêm `base` và `head` nếu cần so sánh revision cụ thể. Bỏ qua `mode` sẽ giữ nguyên [chế độ scan mặc định](action.yml) cùng các tham số `target`, `ledger`, `fail-on` và `sarif-output`.

## Học từ các test hay lỗi lặp lại

Chạy `PYTHONPATH=src python3 -m pytest -p kintsugi.pytest_feedback -q` để ưu tiên chạy sớm các test hay lỗi từ các lượt chạy hoàn chỉnh gần nhất. Plugin luôn giữ đủ 100% số test đã thu thập và tự quay lại thứ tự gốc nếu thứ hạng đề xuất làm lỗi xuất hiện muộn hơn. [Xem phép so sánh có thể tái hiện với pytest --ff](docs/pytest-feedback.md).

## Tính năng chính

- **Kiểm tra thay đổi test bằng Python AST & Demo offline (`kintsugi review`, `kintsugi demo`):** So sánh tĩnh assertion của `unittest` và `pytest`, bắt chính xác `REMOVED_CHECK` và lỗi đổi kỳ vọng âm thầm `EXPECTATION_CHANGED` (`0 → 5`), mở rộng tĩnh vòng lặp `for` hằng số và `@pytest.mark.parametrize`, trả tư vấn `NEEDS_REVIEW_INCONCLUSIVE` cho refactor động, hỗ trợ `--files` không cần Git và ẩn trích đoạn mã theo mặc định.
- **Lõi Rust thuần `std` không phụ thuộc ngoài (`kintsugi-rs`, `MSRV 1.75.0`):** Hook bảo mật `PreToolUse` tốc độ cao, bộ chứng minh nghĩa vụ định kiểu 7 miền (`PROVEN | VIOLATED | UNKNOWN | UNSUPPORTED`), bộ quy tắc kiến trúc & ranh giới import đa ngôn ngữ `RuleIR`, lọc hunk git-diff đã stage, và phát hành binary dựng sẵn cho Linux/macOS có ký Sigstore Cosign + SLSA Build Provenance.
- **FlowEngine 4.3 & `flow-guard` native (`kintsugi flow`, `kintsugi-rs flow-guard`):** Luồng làm việc 4 chặng tất định `init → gate → verify → deliver` (`M1..M8`), cổng chống làm yếu test cho 5 ngôn ngữ (Python, Rust, JS/TS/TSX, Solidity, Go), leo thang model đơn điệu từ thấp lên cao, làn nhanh `speed_race` giữ nguyên kiểm tra rò rỉ & giới hạn đường dẫn, cùng biên nhận kiểm toán chéo Ed25519/HMAC.
- **Tường lửa DLP & chống lộ bí mật trước khi push (`kintsugi pre-push-scan`):** Quét fail-closed toàn bộ file theo dõi, diff đã stage, tên file nhạy cảm và lịch sử commit chưa push để chặn khóa PEM, API/GitHub/JWT token, chuỗi entropy cao, IP nội bộ RFC1918 và đường dẫn máy cá nhân; hỗ trợ cài thẳng `.git/hooks/pre-push` (`--install-hook`).
- **Software Garden & `VerificationBundle/1` ký Ed25519 (`kintsugi garden-check`):** Khóa giới hạn kích thước file mới (`<= 800` dòng), kiểm tra đồng nhất phiên bản SemVer giữa Rust/Python/manifest, khóa ranh giới import Core/Runtime và đóng gói bằng chứng thực thi ký Ed25519 ngoài workspace.
- **MCP Server không phụ thuộc ngoài & nén ngữ cảnh `KMI/1` (`kintsugi mcp`, `kintsugi compile`):** Máy chủ JSON-RPC 2.0 `stdio` tích hợp sẵn cho Codex CLI, Claude Code, Cursor, Windsurf, Cline và Zed (hỗ trợ các profile `default`, `v3`, `workflow`, `full`), kèm header ngữ cảnh JIT `KMI/1` gọn nhẹ và báo cáo chênh lệch token có dấu (`net_token_delta`, `compression_ratio`).
- **Tự tiến hóa khép kín, Telemetry bất biến thứ tự & `pytest_feedback`:** Thống kê theo patch duy nhất `(client, session_id, patch_digest)` đồng nhất giữa Rust và Python, lọc trùng tín hiệu trong vòng tự tiến hóa (`evo_loop.py`), plugin tùy chọn `pytest -p kintsugi.pytest_feedback`, và bộ kiểm chứng đối kháng tất định tốc độ cao `kintsugi crucible` (hỗ trợ chứng minh hình thức Z3 SMT tùy chọn).
- **Reviewer `.pyz` di động, Cloud Sandbox & Workflow Base đa ngành:** Đóng gói reviewer offline 1 file duy nhất (`kintsugi tools doctor/setup`), phiên bản `cloud-sandbox/` độc lập tự cập nhật ghim SHA-256 kèm 2-process IPC Truth Gate, và nền tảng `workflow_base` không cần CLI (`--profile workflow`) cho kế toán, kiểm toán, nhân sự và vận hành với tách khóa duyệt chủ sở hữu Ed25519, đối chiếu `Decimal` chính xác và kiểm chứng công thức Excel `=SUM(...)`.

## Tài liệu chuyên sâu & cài đặt mở rộng

- [Cấu hình MCP cho Codex, Claude Code và các trình soạn thảo](docs/HARNESS_REFERENCE.md#mcp-setup) · `kintsugi mcp --profile v3`
- [Binary Rust dựng sẵn, Cargo và cài từ mã nguồn](docs/HARNESS_REFERENCE.md#installation) · `cargo install kintsugi-harness`
- [FlowEngine, `flow-guard` native và kiến trúc hệ thống](docs/HARNESS_REFERENCE.md#capabilities) · `kintsugi flow --help`
- [Cloud Sandbox](cloud-sandbox/README.md) · [Hướng dẫn Workflow Base](docs/WORKFLOW_BASE_GUIDE.md)
- [Phương pháp benchmark và kiểm chứng cục bộ](docs/HARNESS_REFERENCE.md#benchmarks) · [Tài liệu kỹ thuật đầy đủ](docs/HARNESS_REFERENCE.md)

[![CI](https://github.com/tunguyen1993/kintsugi-harness/actions/workflows/ci-and-arena-verification.yml/badge.svg)](https://github.com/tunguyen1993/kintsugi-harness/actions/workflows/ci-and-arena-verification.yml)
[![crates.io](https://img.shields.io/crates/v/kintsugi-harness.svg)](https://crates.io/crates/kintsugi-harness)
[![PyPI](https://img.shields.io/pypi/v/kintsugi-harness.svg)](https://pypi.org/project/kintsugi-harness/)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/tunguyen1993/kintsugi-harness/badge)](https://securityscorecards.dev/viewer/?uri=github.com/tunguyen1993/kintsugi-harness)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust MSRV 1.75.0](https://img.shields.io/badge/Rust_MSRV-1.75.0-DEA584.svg)](Cargo.toml)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B_%28stdlib%29-3776AB.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-success.svg)](Cargo.toml)

## Đóng góp

Phát hiện một ca refactor bị Kintsugi phân loại nhầm? Hãy gửi kèm ví dụ tối giản trước/sau cùng verdict bạn kỳ vọng (nhớ xóa toàn bộ dữ liệu riêng tư trước khi gửi).

[Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Apache 2.0](LICENSE)
