"""What documented numbers in a call to a Windows function mean, in plain Vietnamese (`win-constants-v1`).

General Windows knowledge from the public headers (winnt.h, winsvc.h, winuser.h, winreg.h, fileapi.h, winioctl.h...). One row =
function without its A/W ending -> (argument position, label, meanings). Nothing depends on a file, vendor or question. A
value that is not in the table gives no text; it is never guessed.
"""
from . import api_table as T

VERSION = "win-constants-v1"
ALL_ACCESS = (0x1FFFFF, 0x1F0FFF)
_PROCESS = {0x1: "buộc dừng", 0x2: "tạo luồng trong đó", 0x8: "đổi vùng nhớ của nó", 0x10: "đọc bộ nhớ của nó", 0x20: "ghi vào bộ nhớ của nó",
            0x40: "sao chép tay cầm của nó", 0x200: "đổi thiết lập của nó", 0x400: "xem thông tin", 0x800: "tạm dừng hoặc cho chạy tiếp", 0x1000: "xem vài thông tin cơ bản", 0x100000: "chờ nó kết thúc"}
_THREAD = {0x1: "buộc dừng", 0x2: "tạm dừng hoặc cho chạy tiếp", 0x8: "đọc trạng thái chạy", 0x10: "đổi trạng thái chạy", 0x20: "đổi thiết lập", 0x40: "xem thông tin", 0x100000: "chờ nó kết thúc"}
_SERVICE_START = {0: "nạp ngay lúc máy khởi động", 1: "nạp lúc Windows khởi động", 2: "tự chạy mỗi lần bật máy", 3: "chỉ chạy khi có yêu cầu, không tự chạy lúc bật máy", 4: "bị tắt, không chạy được"}
_SERVICE_TYPE = {1: "trình điều khiển chạy cùng nhân Windows", 2: "trình điều khiển hệ thống file", 0x10: "chương trình chạy nền riêng", 0x20: "chương trình chạy nền chung tiến trình",
                 0x110: "chương trình chạy nền riêng, có thể hiện cửa sổ", 0x120: "chương trình chạy nền chung tiến trình, có thể hiện cửa sổ"}
_ROOT = {0x80000000: "nhánh kiểu file và thành phần (HKEY_CLASSES_ROOT)", 0x80000001: "nhánh của tài khoản đang dùng (HKEY_CURRENT_USER)", 0x80000002: "nhánh chung cho cả máy (HKEY_LOCAL_MACHINE)",
         0x80000003: "nhánh của mọi tài khoản (HKEY_USERS)", 0x80000005: "nhánh cấu hình phần cứng (HKEY_CURRENT_CONFIG)"}
_HOOK = {-1: "thông báo của hộp thoại, menu", 0: "ghi lại phím và chuột", 1: "phát lại phím và chuột", 2: "bàn phím", 3: "các thông báo mà chương trình nhận được", 4: "các thông báo gửi tới cửa sổ",
         5: "việc tạo, đóng, chuyển cửa sổ", 6: "thông báo của hộp thoại, menu trên cả màn hình làm việc", 7: "chuột", 9: "các hook khác", 10: "sự kiện của vỏ Windows", 11: "lúc chương trình rảnh",
         12: "các thông báo mà cửa sổ đã xử lý", 13: "bàn phím, ở mức thấp cho cả máy", 14: "chuột, ở mức thấp cho cả máy"}
_PROTECT = {0x02: "chỉ đọc", 0x04: "đọc và ghi", 0x10: "chỉ chạy", 0x20: "đọc và chạy", 0x40: "đọc, ghi và chạy", 0x80: "chạy và ghi bản riêng"}
_IOCTL = {0x74080: "hỏi ổ đĩa có hỗ trợ tự báo tình trạng (SMART) không", 0x7C088: "đọc dữ liệu nhận dạng và tình trạng của ổ đĩa (SMART), trong đó có thể có số sê-ri", 0x7C084: "gửi lệnh SMART tới ổ đĩa",
          0x2D1400: "hỏi thông tin nhận dạng của thiết bị lưu trữ, trong đó có thể có số sê-ri", 0x4D008: "gửi lệnh trực tiếp tới bộ điều khiển ổ đĩa", 0x4D014: "gửi lệnh trực tiếp tới ổ đĩa",
          0x70000: "hỏi kích thước ổ đĩa", 0x560000: "hỏi ổ đĩa nằm trên thiết bị nào", 0x170002: "hỏi thông tin card mạng, ví dụ địa chỉ MAC", 0x9C040: "nén một file hoặc thư mục", 0x900A8: "đọc liên kết của một file"}


def one(table):
    return lambda n: table.get(n)


def flags(table, full=()):
    """Meanings of the set bits; full: values that mean every right."""
    def read(n):
        if n in full:
            return "toàn quyền"
        return ", ".join(text for bit, text in table.items() if n & bit) if n > 0 else None
    return read


_access = lambda n: "đọc và ghi" if n & 0xC0000000 == 0xC0000000 or n & 0x10000000 else "đọc" if n & 0x80000000 else "ghi" if n & 0x40000000 else "xóa" if n & 0x10000 else "chỉ hỏi thông tin" if n == 0 else None  # noqa: E731
_port = lambda n: f"số {n}" if 0 < n < 65536 else None  # noqa: E731
_PROC, _REGISTRY = ("quyền xin đối với tiến trình", flags(_PROCESS, ALL_ACCESS)), ("nơi trong registry", one(_ROOT))
_MEMORY, _MESSAGE = "quyền của vùng nhớ", None
TABLE = {
    "OpenProcess": [(0, *_PROC)], "NtOpenProcess": [(1, *_PROC)],
    "OpenThread": [(0, "quyền xin đối với luồng", flags(_THREAD, (0x1FFFFF, 0x1F03FF)))],
    "CreateService": [(4, "loại dịch vụ", one(_SERVICE_TYPE)), (5, "kiểu khởi động của dịch vụ", one(_SERVICE_START))],
    "ChangeServiceConfig": [(1, "loại dịch vụ", one(_SERVICE_TYPE)), (2, "kiểu khởi động của dịch vụ", one(_SERVICE_START))],
    "ControlService": [(1, "lệnh", one({1: "dừng", 2: "tạm dừng", 3: "chạy tiếp"}))],
    "SetWindowsHook": [(0, "loại sự kiện", one(_HOOK))],
    "SetWindowsHookEx": [(0, "loại sự kiện", one(_HOOK)), (3, "phạm vi", one({0: "mọi chương trình trên màn hình làm việc"}))],
    **{f"Reg{x}": [(0, *_REGISTRY)] for x in ("OpenKey", "OpenKeyEx", "CreateKey", "CreateKeyEx", "SetValue", "SetValueEx", "SetKeyValue", "QueryValue", "QueryValueEx", "GetValue", "DeleteKey",
                                            "DeleteKeyEx", "DeleteTree", "DeleteValue", "DeleteKeyValue", "EnumKey", "EnumKeyEx", "EnumValue", "NotifyChangeKeyValue", "LoadKey", "SaveKey")},
    "CreateFile": [(1, "quyền mở", _access), (4, "cách mở", one({1: "tạo mới, lỗi nếu đã có", 2: "tạo mới, ghi đè nếu đã có", 3: "chỉ mở cái đã có", 4: "mở, tạo mới nếu chưa có", 5: "mở và xóa nội dung cũ"}))],
    "MoveFileEx": [(2, "lúc làm", lambda n: "chờ tới lần khởi động máy sau" if n > 0 and n & 4 else None)],
    "VirtualAlloc": [(3, _MEMORY, one(_PROTECT))], "VirtualAllocEx": [(4, _MEMORY, one(_PROTECT))],
    "VirtualProtect": [(2, _MEMORY, one(_PROTECT))], "VirtualProtectEx": [(3, _MEMORY, one(_PROTECT))],
    "CreateProcess": [(5, "cách chạy", flags({0x4: "tạm dừng ngay khi vừa tạo", 0x8: "không gắn cửa sổ dòng lệnh", 0x10: "mở cửa sổ dòng lệnh mới", 0x8000000: "không hiện cửa sổ dòng lệnh"}))],
    "WinExec": [(1, "cửa sổ", one({0: "ẩn"}))], "ShellExecute": [(5, "cửa sổ", one({0: "ẩn"}))],
    "socket": [(1, "kiểu truyền", one({1: "có kết nối (TCP)", 2: "gửi từng gói, không cần kết nối trước (UDP)", 3: "tự dựng gói tin"}))],
    "WSASocket": [(1, "kiểu truyền", one({1: "có kết nối (TCP)", 2: "gửi từng gói, không cần kết nối trước (UDP)", 3: "tự dựng gói tin"}))],
    "htons": [(0, "cổng mạng", _port)], "WinHttpConnect": [(2, "cổng mạng", _port)], "InternetConnect": [(2, "cổng mạng", _port)],
    "WinHttpOpenRequest": [(6, "kiểu", lambda n: "có mã hóa (HTTPS)" if n > 0 and n & 0x800000 else None)],
    "CreateToolhelp32Snapshot": [(0, "liệt kê", flags({0x1: "vùng nhớ", 0x2: "tiến trình", 0x4: "luồng", 0x8: "thư viện của một tiến trình"}))],
    "DeviceIoControl": [(1, "lệnh", one(_IOCTL))],
    "ExitWindowsEx": [(0, "việc", lambda n: "khởi động lại máy" if n & 2 else "tắt máy" if n & 9 else "đăng xuất" if n in (0, 4) else None)],
    "SystemParametersInfo": [(0, "thiết lập", one({0x14: "đổi hình nền", 0x73: "xem hình nền", 0x11: "bật hoặc tắt trình bảo vệ màn hình"}))],
    "MiniDumpWriteDump": [(3, "nội dung", lambda n: "toàn bộ bộ nhớ của tiến trình" if n > 0 and n & 2 else "phần tối thiểu" if n == 0 else None)],
}
# Names of Windows privileges, passed as text.
PRIVILEGE = {"SeDebugPrivilege": "được mở và xem tiến trình của tài khoản khác hoặc của hệ thống", "SeShutdownPrivilege": "được tắt máy", "SeLoadDriverPrivilege": "được nạp trình điều khiển",
             "SeBackupPrivilege": "được đọc mọi file để sao lưu", "SeRestorePrivilege": "được ghi mọi file để khôi phục", "SeTakeOwnershipPrivilege": "được chiếm quyền sở hữu file hoặc khóa registry",
             "SeSecurityPrivilege": "được quản lý nhật ký bảo mật", "SeImpersonatePrivilege": "được làm việc dưới quyền tài khoản khác", "SeTcbPrivilege": "được làm việc như một phần của hệ điều hành"}


def short(name):
    """The name as TABLE writes it: without the A or W ending."""
    name = T.native(name)
    return name if name in TABLE or name[-1:] not in "AW" else name[:-1]


def explain(name, numbers):
    """name of the function, its arguments as numbers (None = not a plain number) -> ["loại dịch vụ: ...", ...]"""
    out = []
    for at, label, read in TABLE.get(short(name), ()):
        n = numbers[at] if at < len(numbers) else None
        if n is None:
            continue
        if label == _REGISTRY[0]:
            n &= 0xFFFFFFFF                                  # Ghidra writes the 64-bit form 0xffffffff80000002
        said = read(n)
        if said:
            out.append(f"{label}: {said}")
    return out


def hidden_call(numbers):
    """A call whose function name is not visible. Only a value that is documented for one use is named: the access mask of
    "every right to a process or thread" as the first of three arguments, the form of OpenProcess and OpenThread."""
    if len(numbers) == 3 and numbers[0] in ALL_ACCESS:
        return ["giá trị đầu tiên là mức toàn quyền của Windows đối với một tiến trình hoặc luồng"]
    return []
