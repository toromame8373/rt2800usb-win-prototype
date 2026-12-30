/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * GUI front-end for the RT2870 WinUSB user-mode prototype.
 * Scan result list + LED on/off/blink buttons. All device logic is
 * shared with the CLI by including rt2870_usermode.c (its main is
 * renamed away); printf diagnostics are captured through a pipe
 * into the log pane.
 */
#define main rt2870_cli_main_unused
#include "rt2870_usermode.c"
#undef main

#include <commctrl.h>
#include <io.h>
#include <fcntl.h>

#define IDC_INIT   1001
#define IDC_SCAN   1002
#define IDC_LED_ON 1003
#define IDC_LED_OFF 1004
#define IDC_LED_BLINK 1005
#define IDC_LIST   1006
#define IDC_LOG    1007
#define IDC_STATUS 1008
#define IDC_PASSWORD 1009
#define IDC_CONNECT 1010
#define IDC_DISCONNECT 1011
#define IDC_PWLABEL 1012
#define WM_APP_LOG (WM_APP + 1)
#define WM_APP_DONE (WM_APP + 2)
#define TIMER_BLINK 1

static HWND g_hwnd, g_list, g_log, g_status;
static HWND g_btn_init, g_btn_scan, g_btn_on, g_btn_off, g_btn_blink;
static HWND g_password, g_btn_connect, g_btn_disconnect;
static int g_connected;
static dev_t g_dev;
static int g_initialized;
static int g_busy;
static int g_blinking;
static int g_blink_state;

static void set_status(const char *text)
{
    SetWindowTextA(g_status, text);
}

static void update_buttons(void)
{
    EnableWindow(g_btn_init, !g_busy && !g_initialized);
    EnableWindow(g_btn_scan, !g_busy && g_initialized);
    EnableWindow(g_btn_on, !g_busy && g_initialized);
    EnableWindow(g_btn_off, !g_busy && g_initialized);
    EnableWindow(g_btn_blink, !g_busy && g_initialized);
    EnableWindow(g_btn_connect, !g_busy && g_initialized && !g_connected);
    EnableWindow(g_btn_disconnect, g_connected);
    SetWindowTextA(g_btn_blink, g_blinking ? "LED Blink Stop"
                                           : "LED Blink");
}

static FILE *g_log_file;
static char g_log_path[MAX_PATH];

/* Open rt2870-gui.log beside the exe (append). */
static void open_log_file(void)
{
    char exe[MAX_PATH];
    DWORD len = GetModuleFileNameA(NULL, exe, sizeof(exe));
    char *slash;
    SYSTEMTIME st;
    if (len == 0 || len >= sizeof(exe))
        return;
    slash = strrchr(exe, '\\');
    if (!slash)
        return;
    slash[1] = 0;
    snprintf(g_log_path, sizeof(g_log_path), "%srt2870-gui.log", exe);
    g_log_file = fopen(g_log_path, "a");
    if (!g_log_file) {
        /* Fall back to current directory. */
        snprintf(g_log_path, sizeof(g_log_path), "rt2870-gui.log");
        g_log_file = fopen(g_log_path, "a");
    }
    if (g_log_file) {
        GetLocalTime(&st);
        fprintf(g_log_file,
                "\n==== rt2870-gui start %04d-%02d-%02d %02d:%02d:%02d ====\n",
                st.wYear, st.wMonth, st.wDay,
                st.wHour, st.wMinute, st.wSecond);
        fflush(g_log_file);
    }
}

/* Reader thread: pipe -> log file + log pane (via PostMessage).
 * The EDIT control only breaks lines on CRLF, while printf emits
 * bare LF, so convert LF to CRLF for the pane (file keeps LF). */
static DWORD WINAPI log_thread(LPVOID param)
{
    int fd = (int)(intptr_t)param;
    char buf[1024];
    int n;
    while ((n = _read(fd, buf, sizeof(buf) - 1)) > 0) {
        char *copy;
        int i, j;
        buf[n] = 0;
        if (g_log_file) {
            fwrite(buf, 1, (size_t)n, g_log_file);
            fflush(g_log_file);
        }
        copy = malloc((size_t)n * 2 + 1);
        if (!copy)
            break;
        for (i = 0, j = 0; i < n; i++) {
            if (buf[i] == '\n' && (i == 0 || buf[i - 1] != '\r'))
                copy[j++] = '\r';
            copy[j++] = buf[i];
        }
        copy[j] = 0;
        if (!PostMessageA(g_hwnd, WM_APP_LOG, 0, (LPARAM)copy))
            free(copy);
    }
    return 0;
}

static void redirect_stdio_to_log(void)
{
    int fds[2];
    if (_pipe(fds, 65536, _O_BINARY) != 0)
        return;
    _dup2(fds[1], _fileno(stdout));
    _dup2(fds[1], _fileno(stderr));
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    CloseHandle(CreateThread(NULL, 0, log_thread,
                             (LPVOID)(intptr_t)fds[0], 0, NULL));
}

static int gui_init_device(void)
{
    size_t fw_len = 0;
    char used[MAX_PATH] = {0};
    uint8_t *fw;
    memset(&g_dev, 0, sizeof(g_dev));
    if (enumerate(&g_dev, 1, 1) <= 0 || !g_dev.usb) {
        printf("device not opened. Plug in WLI-UC-G300N and bind "
               "it to WinUSB (Zadig) first.\n");
        return -1;
    }
    if (query_pipes(&g_dev) != 0 || read_chip_eeprom(&g_dev) != 0)
        return -1;
    fw = find_firmware(NULL, &fw_len, used, sizeof(used));
    if (!fw) {
        printf("rt2870.bin not found beside exe.\n");
        return -1;
    }
    printf("firmware: %s (%zu bytes)\n", used, fw_len);
    if (load_firmware(&g_dev, fw, fw_len) != 0 ||
        enable_radio(&g_dev) != 0) {
        free(fw);
        return -1;
    }
    free(fw);
    return 0;
}

static void fill_list(void)
{
    int i;
    ListView_DeleteAllItems(g_list);
    for (i = 0; i < bss_count; i++) {
        rt2870_bss_entry *e = &bss_list[i];
        char ssid[RT2870_SSID_MAX + 1], bssid[32], sec[64], num[16];
        LVITEMA item;
        int j;
        memcpy(ssid, e->ssid, e->ssid_len);
        ssid[e->ssid_len] = 0;
        for (j = 0; j < e->ssid_len; j++)
            if ((unsigned char)ssid[j] < 0x20 ||
                (unsigned char)ssid[j] == 0x7f)
                ssid[j] = '.';
        snprintf(bssid, sizeof(bssid), "%02x:%02x:%02x:%02x:%02x:%02x",
                 e->bssid[0], e->bssid[1], e->bssid[2],
                 e->bssid[3], e->bssid[4], e->bssid[5]);
        snprintf(sec, sizeof(sec), "%s%s%s%s",
                 e->wpa3_sae ? "WPA3-SAE " : "",
                 e->wpa2_psk ? "WPA2-PSK " : "",
                 e->pmf_required ? "PMF-required " :
                 e->pmf_capable ? "PMF-capable " : "",
                 (!e->rsn_present && !e->privacy) ? "open" : "");
        memset(&item, 0, sizeof(item));
        item.mask = LVIF_TEXT;
        item.iItem = i;
        snprintf(num, sizeof(num), "%u", e->channel);
        item.pszText = num;
        ListView_InsertItem(g_list, &item);
        ListView_SetItemText(g_list, i, 1,
                             e->ssid_len ? ssid : "(hidden)");
        ListView_SetItemText(g_list, i, 2, bssid);
        ListView_SetItemText(g_list, i, 3, sec);
        if (e->rssi_dbm) {
            snprintf(num, sizeof(num), "%d", e->rssi_dbm);
            ListView_SetItemText(g_list, i, 4, num);
        }
    }
}

typedef struct {
    int job; /* 1=init, 2=scan, 3=connect */
    rt2870_bss_entry bss;
    char password[128];
} job_t;

static DWORD WINAPI worker_thread(LPVOID param)
{
    job_t *job = param;
    int rc;
    if (job->job == 1)
        rc = gui_init_device();
    else if (job->job == 2)
        rc = do_scan(&g_dev, 300, 1);
    else {
        g_connected = 1;
        rc = do_connect_bss(&g_dev, &job->bss, job->password, 0, 0);
        g_connected = 0;
    }
    PostMessageA(g_hwnd, WM_APP_DONE, (WPARAM)job->job, (LPARAM)rc);
    free(job);
    return 0;
}

static void start_job(int job)
{
    job_t *j = malloc(sizeof(*j));
    if (!j)
        return;
    j->job = job;
    g_busy = 1;
    update_buttons();
    set_status(job == 1 ? "Initializing..." :
               job == 2 ? "Scanning..." : "Connecting...");
    CloseHandle(CreateThread(NULL, 0, worker_thread, j, 0, NULL));
}

static void start_connect(void)
{
    int sel = ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
    job_t *j;
    if (sel < 0 || sel >= bss_count) {
        set_status("Select a network in the list first (Scan).");
        return;
    }
    j = calloc(1, sizeof(*j));
    if (!j)
        return;
    j->job = 3;
    j->bss = bss_list[sel];
    GetWindowTextA(g_password, j->password, sizeof(j->password));
    g_connect_stop = 0;
    g_connected = 1;
    g_busy = 1;
    update_buttons();
    set_status("Connecting...");
    CloseHandle(CreateThread(NULL, 0, worker_thread, j, 0, NULL));
}

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg,
                                 WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE: {
        INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES };
        LVCOLUMNA col;
        static const struct { const char *title; int width; } cols[] = {
            { "ch", 40 }, { "SSID", 220 }, { "BSSID", 140 },
            { "Security", 180 }, { "RSSI", 60 },
        };
        size_t i;
        InitCommonControlsEx(&icc);
        g_btn_init = CreateWindowA("BUTTON", "Init (FW load)",
            WS_CHILD | WS_VISIBLE, 10, 10, 130, 30, hwnd,
            (HMENU)IDC_INIT, NULL, NULL);
        g_btn_scan = CreateWindowA("BUTTON", "Scan",
            WS_CHILD | WS_VISIBLE, 150, 10, 90, 30, hwnd,
            (HMENU)IDC_SCAN, NULL, NULL);
        g_btn_on = CreateWindowA("BUTTON", "LED On",
            WS_CHILD | WS_VISIBLE, 260, 10, 80, 30, hwnd,
            (HMENU)IDC_LED_ON, NULL, NULL);
        g_btn_off = CreateWindowA("BUTTON", "LED Off",
            WS_CHILD | WS_VISIBLE, 350, 10, 80, 30, hwnd,
            (HMENU)IDC_LED_OFF, NULL, NULL);
        g_btn_blink = CreateWindowA("BUTTON", "LED Blink",
            WS_CHILD | WS_VISIBLE, 440, 10, 110, 30, hwnd,
            (HMENU)IDC_LED_BLINK, NULL, NULL);
        CreateWindowA("STATIC", "Password:",
            WS_CHILD | WS_VISIBLE, 10, 52, 70, 20, hwnd,
            (HMENU)IDC_PWLABEL, NULL, NULL);
        g_password = CreateWindowA("EDIT", "",
            WS_CHILD | WS_VISIBLE | WS_BORDER | ES_PASSWORD |
            ES_AUTOHSCROLL,
            85, 50, 220, 24, hwnd, (HMENU)IDC_PASSWORD, NULL, NULL);
        g_btn_connect = CreateWindowA("BUTTON", "Connect",
            WS_CHILD | WS_VISIBLE, 315, 50, 90, 24, hwnd,
            (HMENU)IDC_CONNECT, NULL, NULL);
        g_btn_disconnect = CreateWindowA("BUTTON", "Disconnect",
            WS_CHILD | WS_VISIBLE, 415, 50, 100, 24, hwnd,
            (HMENU)IDC_DISCONNECT, NULL, NULL);
        g_status = CreateWindowA("STATIC",
            "Place rt2870.bin beside exe, bind device to WinUSB, "
            "then Init.",
            WS_CHILD | WS_VISIBLE, 10, 80, 640, 20, hwnd,
            (HMENU)IDC_STATUS, NULL, NULL);
        g_list = CreateWindowA(WC_LISTVIEWA, "",
            WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL,
            10, 104, 640, 200, hwnd, (HMENU)IDC_LIST, NULL, NULL);
        ListView_SetExtendedListViewStyle(g_list,
            LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        for (i = 0; i < sizeof(cols) / sizeof(cols[0]); i++) {
            memset(&col, 0, sizeof(col));
            col.mask = LVCF_TEXT | LVCF_WIDTH;
            col.pszText = (LPSTR)cols[i].title;
            col.cx = cols[i].width;
            ListView_InsertColumn(g_list, (int)i, &col);
        }
        g_log = CreateWindowA("EDIT", "",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_BORDER |
            ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
            10, 312, 640, 180, hwnd, (HMENU)IDC_LOG, NULL, NULL);
        /* Default EDIT limit (~32K) silently drops later log text. */
        SendMessageA(g_log, EM_SETLIMITTEXT, 0, 0);
        update_buttons();
        return 0;
    }
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDC_INIT:
            start_job(1);
            break;
        case IDC_SCAN:
            start_job(2);
            break;
        case IDC_CONNECT:
            g_blinking = 0;
            KillTimer(hwnd, TIMER_BLINK);
            start_connect();
            update_buttons();
            break;
        case IDC_DISCONNECT:
            g_connect_stop = 1;
            set_status("Disconnecting...");
            break;
        case IDC_LED_ON:
            g_blinking = 0;
            KillTimer(hwnd, TIMER_BLINK);
            led_set(&g_dev, 1);
            update_buttons();
            break;
        case IDC_LED_OFF:
            g_blinking = 0;
            KillTimer(hwnd, TIMER_BLINK);
            led_set(&g_dev, 0);
            update_buttons();
            break;
        case IDC_LED_BLINK:
            g_blinking = !g_blinking;
            if (g_blinking) {
                g_blink_state = 1;
                led_set(&g_dev, 1);
                SetTimer(hwnd, TIMER_BLINK, 500, NULL);
            } else {
                KillTimer(hwnd, TIMER_BLINK);
                led_set(&g_dev, 0);
            }
            update_buttons();
            break;
        }
        return 0;
    case WM_TIMER:
        if (wp == TIMER_BLINK && g_blinking) {
            g_blink_state = !g_blink_state;
            led_set(&g_dev, g_blink_state);
        }
        return 0;
    case WM_APP_LOG: {
        char *text = (char *)lp;
        int len = GetWindowTextLengthA(g_log);
        SendMessageA(g_log, EM_SETSEL, len, len);
        SendMessageA(g_log, EM_REPLACESEL, FALSE, (LPARAM)text);
        SendMessageA(g_log, EM_SCROLLCARET, 0, 0);
        free(text);
        return 0;
    }
    case WM_APP_DONE: {
        int job = (int)wp, rc = (int)lp;
        g_busy = 0;
        if (job == 1) {
            g_initialized = (rc == 0);
            set_status(rc == 0 ? "Initialized. Ready to scan / LED."
                               : "Init failed. See log pane / rt2870-gui.log.");
        } else if (job == 3) {
            set_status(rc == 0 ? "Disconnected (was connected)."
                               : "Connect failed. See log pane / rt2870-gui.log.");
        } else {
            fill_list();
            {
                char buf[64];
                snprintf(buf, sizeof(buf), "Scan done: %d network(s).",
                         bss_count);
                set_status(buf);
            }
        }
        update_buttons();
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev,
                   LPSTR cmdline, int show)
{
    WNDCLASSA wc;
    MSG msg;
    (void)prev; (void)cmdline;
    SetConsoleOutputCP(CP_UTF8);
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = inst;
    wc.lpszClassName = "Rt2870Gui";
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    RegisterClassA(&wc);
    g_hwnd = CreateWindowA("Rt2870Gui",
        "RT2870 WinUSB GUI v0.4.2",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
        680, 545, NULL, NULL, inst, NULL);
    if (!g_hwnd)
        return 1;
    open_log_file();
    redirect_stdio_to_log();
    printf("rt2870-gui v0.4.2\n");
    if (g_log_file)
        printf("log file: %s\n", g_log_path);
    else
        printf("log file: could not open rt2870-gui.log\n");
    ShowWindow(g_hwnd, show);
    UpdateWindow(g_hwnd);
    while (GetMessageA(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    return (int)msg.wParam;
}
