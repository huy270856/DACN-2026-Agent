"""What each group of the API table means for the user, and what it does not prove (`groups-v3`).

General Windows knowledge, one line for EVERY group of api_table.py. The groups SYSTEM and NET mix unrelated things there,
so their lines are divided here. Nothing depends on a file, vendor or question.
"""
from . import api_table as T

VERSION = "groups-v3"            # v2: drivers, messages between programs   v3: IDENTITY names nothing that the cards may not show
MEANS = {
    "NET": "Mạng: chương trình có phần để liên lạc qua mạng. Riêng điều này không cho biết gửi gì, gửi cho ai và khi nào.",
    # the group NET, divided: only functions that send, receive, connect or look up speak of communication
    "NET_LOCAL": "Thông tin mạng của máy: có phần xem cấu hình mạng, card mạng hoặc tên của máy này. Riêng điều này không cho thấy có liên lạc với nơi nào.",
    "NET_SETUP": "Chuẩn bị dùng mạng: có phần khởi động hoặc chuẩn bị việc kết nối. Riêng phần chuẩn bị không cho thấy có gửi hay nhận gì.",
    "NET_LIB": "Thư viện mạng: file khai báo một thư viện dùng cho việc liên lạc qua mạng. Riêng thư viện không cho biết file dùng phần nào của nó, hay có gửi nhận gì không.",
    "NET_ADMIN": "Quản lý mạng nội bộ và tài khoản: file khai báo một thư viện của Windows cho việc này. Riêng điều này không cho thấy có liên lạc với nơi nào.",
    "FILE": "File và thư mục: chương trình có phần làm việc với file trên máy, việc rất phổ biến. Riêng điều này không cho biết là file nào.",
    "REG": "Registry: đây là nơi Windows và các phần mềm lưu thiết lập. Riêng điều này không cho biết thiết lập nào bị đọc hay sửa.",
    "PROC": "Chương trình khác: có phần để chạy, xem hoặc dừng chương trình khác. Riêng điều này không cho biết đó là chương trình nào.",
    "INJECT": "Bộ nhớ của chương trình khác: có phần can thiệp vào một chương trình đang chạy. Công cụ gỡ lỗi, lớp phủ trong game và phần mềm xấu đều dùng, nên riêng nó không cho biết mục đích.",
    "LOAD": "Nạp thêm thành phần: có phần tìm và nạp thư viện lúc chạy, việc rất phổ biến. Riêng điều này không có nghĩa là đưa mã vào chương trình khác.",
    "SERVICE": "Dịch vụ Windows: có phần làm việc với loại chương trình chạy nền. Riêng điều này không cho biết dịch vụ nào, và không có nghĩa là chính file này đang chạy nền.",
    "DRIVER": "Thiết bị và trình điều khiển: có phần cài, gỡ hoặc xem phần mềm giúp Windows dùng thiết bị. Riêng điều này không cho biết là thiết bị nào, và không có nghĩa là việc đó đã được làm.",
    "MESSAGE": "Thông báo giữa các cửa sổ hoặc luồng: có phần gửi thông báo của Windows, việc rất phổ biến. Riêng điều này không cho biết thông báo tới chương trình nào.",
    "INPUT": "Bàn phím và chuột: có phần nhận biết hoặc giả lập phím, chuột; phím tắt và game cũng cần. Riêng điều này không có nghĩa là nó ghi lại những gì bạn gõ.",
    "CLIP": "Bộ nhớ tạm: có phần làm việc với nội dung bạn vừa chép, như chức năng chép và dán. Riêng điều này không cho biết nội dung có được lưu hay gửi đi.",
    "SCREEN": "Hình ảnh trên màn hình: có phần chép hình, dùng để vẽ giao diện hoặc chụp màn hình. Riêng điều này không cho biết là việc nào.",
    "AUDIO": "Âm thanh: có phần thu hoặc phát âm thanh. Phát âm thanh không có nghĩa là thu âm.",
    "CRED": "Đăng nhập: có phần làm việc với tài khoản hoặc mật khẩu lưu trong Windows. Riêng điều này không cho biết là tài khoản nào hay có gửi đi không.",
    "CRYPTO": "Mã hóa và chứng thư: có phần bảo vệ, kiểm tra hoặc giải mã dữ liệu, việc rất phổ biến. Riêng điều này không có nghĩa là nó khóa file của bạn.",
    "CONSOLE": "Dòng lệnh: có phần đọc tham số lúc mở, đọc hoặc in chữ ở cửa sổ dòng lệnh; nhiều chương trình có sẵn phần này. Riêng điều này không cho biết mục đích của chương trình.",
    "PIPE": "Trao đổi giữa các chương trình: có phần chia sẻ dữ liệu với chương trình khác trên máy. Riêng điều này không cho biết với chương trình nào.",
    "GUI": "Giao diện: có phần hiện cửa sổ, thông báo hoặc làm việc với cửa sổ đang mở. Riêng điều này không cho biết mục đích của chương trình.",
    "PRINT": "Máy in: có phần làm việc với máy in. Riêng điều này không cho biết in gì.",
    "RUNTIME": "Thư viện nền: hầu như chương trình nào cũng có, không nói lên chương trình dùng để làm gì.",
    # the group SYSTEM, divided
    "IDENTITY": "Thông tin nhận ra máy: có phần đọc điều có thể dùng để phân biệt máy này với máy khác; bằng chứng ở trên ghi đó là điều gì. Riêng điều này không cho biết nó có được gửi đi không.",
    "ABOUT_PC": "Tình trạng máy: có phần xem phiên bản Windows, phần cứng hoặc nguồn điện, thường để chọn cách chạy phù hợp. Riêng điều này không cho biết thông tin có được gửi đi không.",
    "SETTINGS": "Thiết lập của Windows: có phần đọc hoặc đổi cách máy hoạt động. Riêng điều này không cho biết thiết lập nào đã đổi.",
    "RIGHTS": "Quyền: có phần xem hoặc đổi quyền của chính chương trình này. Riêng điều này không có nghĩa là nó chiếm được quyền quản trị.",
    "DEBUG": "Kiểm tra gỡ lỗi: nhiều chương trình có sẵn phần này do công cụ lập trình thêm vào. Riêng điều này không chứng minh nó đang tìm cách trốn tránh.",
    "INTERNAL": "Việc nội bộ: phần này phục vụ hoạt động của chính chương trình. Riêng nó không cho biết mục đích của chương trình.",
    "DEVICE": "Thiết bị: có phần gửi lệnh tới thiết bị hoặc trình điều khiển. Riêng điều này không cho biết là thiết bị nào.",
    "LOG": "Nhật ký của Windows: có phần đọc hoặc xóa nhật ký. Riêng điều này không cho biết là nhật ký nào.",
    "DUMP": "Ảnh bộ nhớ: có phần ghi lại những gì một chương trình đang giữ trong bộ nhớ. Bản ghi như vậy có thể chứa dữ liệu riêng tư của chương trình đó; riêng điều này không cho biết là chương trình nào.",
    "SYSTEM": "Việc cơ bản của Windows: nhóm rất rộng mà hầu như chương trình nào cũng dùng. Riêng nhóm này không cho biết chương trình làm gì.",
}
_NAMES = {
    "NET_LOCAL": "gethostname GetAdaptersInfo InternetGetConnectedState GetExtendedTcpTable", "NET_SETUP": "htons WinHttpOpen WinHttpConnect WinHttpOpenRequest WSAStartup socket bind",
    "IDENTITY": "GetComputerName GetUserName GetVolumeInformation GetSystemFirmwareTable", "ABOUT_PC": "GetVersion GetSystemInfo GetSystemPowerStatus",
    "SETTINGS": "SetThreadExecutionState SystemParametersInfo ExitWindows LockWorkStation NtRaiseHardError", "RIGHTS": "AdjustTokenPrivileges OpenProcessToken",
    "DEBUG": "IsDebuggerPresent", "INTERNAL": "CreateMutex CoCreateInstance", "DEVICE": "DeviceIoControl SetupDiOpenDevRegKey", "LOG": "OpenEventLog ClearEventLog", "DUMP": "MiniDumpWriteDump"}
SPLIT = {T.api(n)[1]: g for g, names in _NAMES.items() for n in names.split()}           # by phrase: one phrase is one line of the table


def group(name):
    """Group of a function, or None when the table does not know it"""
    known = T.api(name)
    return known and (SPLIT.get(known[1]) or known[0])


_DLLS = {"ws2_32": "NET_LIB", "winhttp": "NET_LIB", "dnsapi": "NET_LIB", "iphlpapi": "NET_LOCAL", "netapi32": "NET_ADMIN"}
LIBRARY = {T.dll(n)[1]: g for n, g in _DLLS.items()}


def library(name):
    """Group of a library of which no function is explained, or None"""
    known = T.dll(name)
    return known and (LIBRARY.get(known[1]) or known[0])
