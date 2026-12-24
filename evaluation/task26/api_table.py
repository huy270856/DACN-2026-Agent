"""What common Windows and .NET functions are documented to do, in plain Vietnamese (`api-table-v1`).

General Windows knowledge only: nothing about a particular program or vendor. Each phrase says what the function is FOR,
never why this file uses it. One line = topic | names | phrase. For a Win32 name the A, W, Ex, ExA and ExW forms are
the same entry. A name that is missing here is shown as "chưa có giải thích đã kiểm", never guessed.
"""
VERSION = "api-table-v1"
_TABLE = """
NET | WinHttpOpen, InternetOpen | bắt đầu một phiên làm việc với web
NET | WinHttpConnect, InternetConnect | chọn máy chủ sẽ kết nối
NET | WinHttpOpenRequest, HttpOpenRequest | chuẩn bị một yêu cầu gửi tới máy chủ web
NET | WinHttpSendRequest, HttpSendRequest | gửi yêu cầu tới máy chủ web
NET | WinHttpReceiveResponse | nhận trả lời của máy chủ web
NET | WinHttpReadData, InternetReadFile | đọc dữ liệu máy chủ trả về
NET | WinHttpWriteData, InternetWriteFile | gửi dữ liệu lên máy chủ
NET | InternetOpenUrl | mở một địa chỉ web
NET | URLDownloadToFile, URLDownloadToCacheFile | tải một file từ mạng về máy
NET | WSAStartup | khởi động thư viện mạng của Windows
NET | socket, WSASocket | tạo một kênh kết nối mạng
NET | connect, WSAConnect | kết nối tới một địa chỉ mạng
NET | bind | gắn kênh mạng với một địa chỉ hoặc cổng trên máy này
NET | listen, accept, WSAAccept | chờ hoặc nhận kết nối từ nơi khác tới
NET | send, sendto, WSASend, WSASendTo | gửi dữ liệu qua mạng
NET | recv, recvfrom, WSARecv, WSARecvFrom | nhận dữ liệu qua mạng
NET | gethostbyname, getaddrinfo, GetAddrInfo, DnsQuery | đổi tên miền thành địa chỉ mạng
NET | gethostname | đọc tên của máy này trên mạng
NET | FtpPutFile | gửi file lên máy chủ FTP
NET | FtpGetFile | tải file từ máy chủ FTP
NET | GetAdaptersInfo, GetAdaptersAddresses | đọc thông tin card mạng của máy
NET | InternetGetConnectedState | kiểm tra máy có đang nối mạng không
NET | IcmpSendEcho, IcmpSendEcho2 | gửi gói ping
FILE | CreateFile, CreateFile2 | mở hoặc tạo file, cũng dùng để mở thiết bị
FILE | ReadFile | đọc dữ liệu từ file hoặc kênh đã mở
FILE | WriteFile | ghi dữ liệu vào file hoặc kênh đã mở
FILE | DeleteFile | xóa một file
FILE | CopyFile, CopyFile2 | sao chép một file
FILE | MoveFile, MoveFileWithProgress | di chuyển hoặc đổi tên file
FILE | ReplaceFile | thay một file bằng file khác
FILE | FindFirstFile, FindNextFile | liệt kê file trong thư mục
FILE | CreateDirectory, SHCreateDirectory | tạo thư mục
FILE | RemoveDirectory | xóa một thư mục rỗng
FILE | GetTempPath, GetTempFileName | lấy đường dẫn thư mục tạm hoặc tên file tạm
FILE | SetFileAttributes | đổi thuộc tính file, ví dụ ẩn hoặc chỉ đọc
FILE | SetEndOfFile | cắt ngắn hoặc nới dài file đang mở
FILE | ReadDirectoryChanges, FindFirstChangeNotification | theo dõi thay đổi trong một thư mục
FILE | SHFileOperation | chép, chuyển, đổi tên hoặc xóa file
FILE | GetOpenFileName | hiện hộp thoại chọn file để mở
FILE | GetSaveFileName | hiện hộp thoại chọn nơi lưu file
FILE | SHBrowseForFolder | hiện hộp thoại chọn thư mục
FILE | GetLogicalDrives, GetLogicalDriveStrings, GetDriveType | xem máy có những ổ đĩa nào
FILE | DragQueryFile, DragAcceptFiles | nhận file người dùng kéo thả vào cửa sổ
REG | RegOpenKey | mở một khóa registry
REG | RegQueryValue, RegGetValue | đọc một giá trị trong registry
REG | RegSetValue, RegSetKeyValue | ghi một giá trị vào registry
REG | RegCreateKey | tạo hoặc mở một khóa registry
REG | RegDeleteKey, RegDeleteTree | xóa một khóa registry
REG | RegDeleteValue, RegDeleteKeyValue | xóa một giá trị trong registry
REG | RegEnumKey, RegEnumValue | liệt kê các mục trong một khóa registry
REG | RegNotifyChangeKeyValue | theo dõi thay đổi của một khóa registry
PROC | CreateProcess, CreateProcessAsUser, CreateProcessWithLogon, CreateProcessWithToken, WinExec | chạy một chương trình khác
PROC | ShellExecute | mở một file, một địa chỉ web hoặc chạy một chương trình khác
PROC | TerminateProcess | buộc dừng một tiến trình, có thể là chính nó
PROC | OpenProcess | mở một tiến trình đang chạy để xem hoặc thao tác
PROC | CreateToolhelp32Snapshot, Process32First, Process32Next, EnumProcesses, K32EnumProcesses | liệt kê các tiến trình đang chạy
PROC | GetExitCodeProcess | xem mã kết thúc của một tiến trình
PROC | QueryFullProcessImageName | xem đường dẫn chương trình của một tiến trình
INJECT | WriteProcessMemory | ghi vào bộ nhớ của một tiến trình được chỉ định, thường là tiến trình khác
INJECT | ReadProcessMemory | đọc bộ nhớ của một tiến trình được chỉ định, thường là tiến trình khác
INJECT | VirtualAllocEx | cấp vùng nhớ, thường là trong một tiến trình khác
INJECT | CreateRemoteThread | tạo luồng chạy trong một tiến trình khác
LOAD | LoadLibrary | nạp thêm một thư viện lúc chạy
LOAD | GetProcAddress | tìm địa chỉ một hàm lúc chạy
LOAD | VirtualProtect | đổi quyền đọc, ghi, chạy của vùng nhớ
SERVICE | OpenSCManager | mở trình quản lý dịch vụ Windows
SERVICE | CreateService | cài một dịch vụ Windows, loại chương trình chạy nền
SERVICE | StartService | khởi động một dịch vụ Windows
SERVICE | ControlService | gửi lệnh dừng hoặc điều khiển tới một dịch vụ Windows
SERVICE | DeleteService | xóa một dịch vụ Windows
SERVICE | StartServiceCtrlDispatcher, RegisterServiceCtrlHandler | tự chạy dưới dạng một dịch vụ Windows
INPUT | SetWindowsHook | theo dõi một loại sự kiện như phím, chuột hoặc cửa sổ; muốn biết loại nào phải đọc mã
INPUT | GetAsyncKeyState, GetKeyState, GetKeyboardState | xem một phím có đang được nhấn không
INPUT | RegisterRawInputDevices, GetRawInputData | nhận dữ liệu thô từ bàn phím, chuột hoặc thiết bị nhập khác
INPUT | RegisterHotKey | đăng ký một phím tắt chung cho cả máy
INPUT | SendInput, keybd_event, mouse_event | giả lập việc nhấn phím hoặc dùng chuột
CLIP | OpenClipboard | mở bộ nhớ tạm (nơi giữ nội dung vừa chép)
CLIP | GetClipboardData | đọc nội dung trong bộ nhớ tạm
CLIP | SetClipboardData | đặt nội dung vào bộ nhớ tạm
SCREEN | BitBlt, StretchBlt | chép hình giữa hai vùng vẽ; dùng để vẽ giao diện, cũng dùng được để chụp màn hình
SCREEN | PrintWindow | chụp lại hình của một cửa sổ
AUDIO | waveInOpen, waveInStart | thu âm từ thiết bị ghi âm
AUDIO | waveOutOpen, PlaySound, sndPlaySound | phát âm thanh
CRED | CredRead | đọc một thông tin đăng nhập đã lưu trong Windows
CRED | CredWrite | lưu một thông tin đăng nhập vào kho của Windows
CRED | CredDelete | xóa một thông tin đăng nhập đã lưu trong Windows
CRED | CredEnumerate | liệt kê các thông tin đăng nhập đã lưu trong Windows
CRED | CredUIPromptForCredentials, CredUIPromptForWindowsCredentials | hiện hộp thoại hỏi tên đăng nhập và mật khẩu
CRED | LogonUser | đăng nhập bằng một tài khoản Windows
CRED | CryptUnprotectData | giải mã dữ liệu đã được Windows bảo vệ theo tài khoản hoặc theo máy
CRYPTO | CryptProtectData | mã hóa dữ liệu theo tài khoản Windows hoặc theo máy
CRYPTO | CryptEncrypt, BCryptEncrypt, NCryptEncrypt | mã hóa dữ liệu
CRYPTO | CryptDecrypt, BCryptDecrypt, NCryptDecrypt | giải mã dữ liệu
CRYPTO | CryptCreateHash, CryptHashData, BCryptCreateHash, BCryptHashData, BCryptHash | tính mã băm, tức dấu vân tay của dữ liệu
CRYPTO | CryptGenRandom, BCryptGenRandom, SystemFunction036 | tạo số ngẫu nhiên
CRYPTO | CertOpenStore, CertOpenSystemStore, CertFindCertificateInStore, CertEnumCertificatesInStore | mở hoặc tìm trong kho chứng thư
CRYPTO | WinVerifyTrust | kiểm tra chữ ký số của một file
SYSTEM | GetComputerName | đọc tên máy
SYSTEM | GetUserName | đọc tên tài khoản đang dùng
SYSTEM | GetVersion, RtlGetVersion | xem phiên bản Windows
SYSTEM | GetSystemInfo, GetNativeSystemInfo, GlobalMemoryStatus | xem thông tin bộ xử lý hoặc bộ nhớ của máy
SYSTEM | GetVolumeInformation | đọc thông tin ổ đĩa, trong đó có số sê-ri
SYSTEM | GetSystemPowerStatus | xem tình trạng pin và nguồn điện
SYSTEM | SetThreadExecutionState | giữ cho máy không tự ngủ
SYSTEM | SystemParametersInfo | đọc hoặc đổi một thiết lập chung của Windows
SYSTEM | AdjustTokenPrivileges, LookupPrivilegeValue | bật, tắt hoặc tra cứu đặc quyền của tiến trình
SYSTEM | OpenProcessToken, GetTokenInformation, CheckTokenMembership | xem quyền của tiến trình, ví dụ có phải quyền quản trị không
SYSTEM | ExitWindows, InitiateSystemShutdown, InitiateShutdown | tắt, khởi động lại máy hoặc đăng xuất
SYSTEM | IsDebuggerPresent, CheckRemoteDebuggerPresent | kiểm tra có công cụ gỡ lỗi đang theo dõi không; mã khởi động của nhiều trình biên dịch cũng gọi
SYSTEM | CreateMutex | tạo khóa đồng bộ, hay dùng để chỉ cho một bản chạy
SYSTEM | CoCreateInstance | dùng một thành phần COM của Windows; muốn biết thành phần nào phải đọc mã
SYSTEM | DeviceIoControl | gửi lệnh trực tiếp tới một thiết bị hoặc trình điều khiển
SYSTEM | MiniDumpWriteDump | ghi ảnh bộ nhớ của một tiến trình ra file
CONSOLE | AttachConsole | gắn vào cửa sổ dòng lệnh của một tiến trình khác, thường là tiến trình cha
CONSOLE | AllocConsole | mở một cửa sổ dòng lệnh mới
CONSOLE | WriteConsole | in chữ ra cửa sổ dòng lệnh
CONSOLE | ReadConsole | đọc chữ người dùng gõ ở cửa sổ dòng lệnh
CONSOLE | GetCommandLine, CommandLineToArgv | đọc các tham số dòng lệnh truyền cho chương trình
PIPE | CreateNamedPipe, ConnectNamedPipe, CreatePipe | tạo kênh trao đổi dữ liệu giữa các tiến trình
PIPE | CreateFileMapping, OpenFileMapping, MapViewOfFile | ánh xạ file hoặc dùng chung vùng nhớ giữa các tiến trình
GUI | CreateWindow, DialogBoxParam, CreateDialogParam, DialogBoxIndirectParam | tạo cửa sổ hoặc hộp thoại
GUI | MessageBox | hiện hộp thông báo
GUI | Shell_NotifyIcon | hiện biểu tượng ở khay hệ thống
GUI | SetForegroundWindow | đưa một cửa sổ lên trước
GUI | GetForegroundWindow, GetWindowText, EnumWindows, FindWindow | tìm hoặc đọc thông tin các cửa sổ đang mở
PRINT | OpenPrinter, StartDoc, PrintDlg | làm việc với máy in
NET | System.Net.WebClient.*, System.Net.Http.HttpClient.*, System.Net.WebRequest.Create, System.Net.HttpWebRequest.* | gửi yêu cầu web hoặc tải dữ liệu từ web
NET | System.Net.Sockets.Socket.*, System.Net.Sockets.TcpClient.* | tạo và dùng kết nối mạng
REG | Microsoft.Win32.RegistryKey.SetValue, Microsoft.Win32.Registry.SetValue | ghi một giá trị vào registry
REG | Microsoft.Win32.RegistryKey.CreateSubKey | tạo hoặc mở một khóa registry
REG | Microsoft.Win32.RegistryKey.GetValue, Microsoft.Win32.Registry.GetValue | đọc một giá trị trong registry
REG | Microsoft.Win32.RegistryKey.OpenSubKey | mở một khóa registry
REG | Microsoft.Win32.RegistryKey.DeleteValue, Microsoft.Win32.RegistryKey.DeleteSubKey, Microsoft.Win32.RegistryKey.DeleteSubKeyTree | xóa một mục trong registry
PROC | System.Diagnostics.Process.Start | chạy một chương trình khác hoặc mở một file
PROC | System.Diagnostics.Process.Kill | buộc dừng một tiến trình
PROC | System.Diagnostics.Process.GetProcesses, System.Diagnostics.Process.GetProcessesByName | liệt kê các tiến trình đang chạy
FILE | System.IO.File.Copy | sao chép một file
FILE | System.IO.File.Delete | xóa một file
FILE | System.IO.File.Move | di chuyển hoặc đổi tên file
FILE | System.IO.File.WriteAllBytes, System.IO.File.WriteAllText, System.IO.File.WriteAllLines, System.IO.File.AppendAllText | ghi nội dung vào một file
FILE | System.IO.File.ReadAllBytes, System.IO.File.ReadAllText, System.IO.File.ReadAllLines | đọc nội dung một file
FILE | System.IO.Directory.Delete | xóa một thư mục
FILE | System.IO.Directory.CreateDirectory | tạo thư mục
FILE | System.IO.Directory.GetFiles, System.IO.Directory.EnumerateFiles | liệt kê file trong thư mục
FILE | System.IO.Path.GetTempPath, System.IO.Path.GetTempFileName | lấy đường dẫn thư mục tạm hoặc tạo file tạm
LOAD | System.Reflection.Assembly.Load, System.Reflection.Assembly.LoadFrom, System.Reflection.Assembly.LoadFile | nạp thêm một thư viện .NET lúc chạy
LOAD | System.Type.InvokeMember, System.Reflection.MethodBase.Invoke | gọi một hàm được chọn lúc chạy
CRYPTO | System.Security.Cryptography.SymmetricAlgorithm.CreateDecryptor | chuẩn bị giải mã dữ liệu
CRYPTO | System.Security.Cryptography.SymmetricAlgorithm.CreateEncryptor | chuẩn bị mã hóa dữ liệu
"""
_DLLS = """
NET | ws2_32, wsock32, mswsock | kết nối mạng
NET | winhttp, wininet, urlmon | làm việc với web
NET | dnsapi | tra cứu tên miền
NET | iphlpapi | xem cấu hình mạng của máy
NET | netapi32 | quản lý mạng và tài khoản Windows
SYSTEM | advapi32 | registry, dịch vụ, tài khoản và quyền
SYSTEM | kernel32, kernelbase, ntdll | việc cơ bản của Windows như file, bộ nhớ, tiến trình
SYSTEM | ole32, oleaut32, combase | thành phần COM của Windows
SYSTEM | setupapi, cfgmgr32 | thiết bị và trình điều khiển
SYSTEM | psapi, wtsapi32, userenv | tiến trình, phiên đăng nhập, hồ sơ người dùng
SYSTEM | version | đọc thông tin phiên bản của file
SYSTEM | dbghelp | gỡ lỗi
FILE | shell32, shlwapi | phần vỏ Windows: mở file, thư mục, khay hệ thống
FILE | comdlg32 | hộp thoại mở và lưu file
GUI | user32, comctl32, uxtheme, dwmapi | cửa sổ, bàn phím, chuột, giao diện
GUI | gdi32, gdiplus, msimg32, d2d1, dwrite | vẽ hình và chữ
GUI | opengl32, d3d9, d3d11, dxgi | đồ họa
AUDIO | winmm, dsound | âm thanh
CRYPTO | crypt32, bcrypt, ncrypt, bcryptprimitives | mã hóa và chứng thư
CRYPTO | wintrust | kiểm tra chữ ký số
CRED | credui | hộp thoại hỏi mật khẩu
CRED | secur32 | xác thực tài khoản
PRINT | winspool | máy in
RUNTIME | msvcrt, ucrtbase, vcruntime140, vcruntime140_1, msvcp140 | thư viện nền của C/C++, hầu như chương trình nào cũng có
RUNTIME | mscoree | chạy chương trình .NET
"""


def _rows(text):
    for line in text.strip().splitlines():
        topic, names, phrase = (x.strip() for x in line.split("|"))
        for n in names.split(","):
            yield n.strip(), (topic, phrase)


API, MANAGED_ALL, DLL = {}, {}, dict(_rows(_DLLS))
for _n, _v in _rows(_TABLE):
    if _n.endswith(".*"):
        MANAGED_ALL[_n[:-1]] = _v
    else:
        for _s in ("",) if "." in _n else ("", "A", "W", "Ex", "ExA", "ExW"):
            assert API.setdefault(_n + _s, _v) == _v, _n


def api(name):
    """-> (topic, phrase) or None"""
    return API.get(name) or next((v for k, v in MANAGED_ALL.items() if name.startswith(k)), None)


def dll(name):
    n = name.lower().rsplit(".dll", 1)[0].rsplit(".drv", 1)[0]
    if n.startswith("api-ms-win-crt"):
        return DLL["msvcrt"]
    return DLL.get(n)
