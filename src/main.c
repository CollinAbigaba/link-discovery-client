/*
 * Link Discovery Client for Windows 11
 * Captures CDP (Cisco) and LLDP (Huawei and other) announcements from the
 * directly connected switch.
 *
 * Capture engines, tried in this order:
 *   1. Npcap / WinPcap (wpcap.dll, loaded dynamically if installed, e.g.
 *      by Wireshark). Enables promiscuous mode, so CDP multicast frames
 *      are received reliably.
 *   2. Packet Monitor (pktmon.exe), built into Windows 10 (1809) and
 *      Windows 11. No third party software needed, but network cards may
 *      filter out CDP multicast unless something enables promiscuous mode.
 *
 * No security feature has to be disabled and no TCP/IP address is required
 * on the adapter. Requires administrative rights (self-elevates via UAC).
 */

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <wchar.h>

#define IDC_COMBO   1001
#define IDC_GET     1002
#define IDC_SAVE    1003
#define IDC_RESULTS 1004
#define IDC_STATUS  1005
#define IDC_CREDIT  1006

#define WM_APP_STATUS (WM_APP + 1)   /* lParam = heap wchar_t* status text  */
#define WM_APP_DONE   (WM_APP + 2)   /* wParam = found count, lParam = text */

#define LISTEN_TOTAL_MS 60000        /* listen up to 60 s                   */
#define LISTEN_GRACE_MS 10000        /* after 1st hit, wait 10 s for more   */
#define LISTEN_HARD_MS  75000        /* absolute cap                        */
#define CHUNK_SECONDS   15           /* pktmon fallback chunk length        */

/* ------------------------------------------------------------------ */
/* dynamic wide string builder                                         */
typedef struct { wchar_t *buf; size_t len, cap; } WBUF;

static void wb_init(WBUF *w) { w->cap = 8192; w->len = 0; w->buf = (wchar_t*)malloc(w->cap * sizeof(wchar_t)); w->buf[0] = 0; }
static void wb_grow(WBUF *w, size_t need) {
    if (w->len + need + 1 > w->cap) {
        while (w->len + need + 1 > w->cap) w->cap *= 2;
        w->buf = (wchar_t*)realloc(w->buf, w->cap * sizeof(wchar_t));
    }
}
static void wb_puts(WBUF *w, const wchar_t *s) {
    size_t n = wcslen(s); wb_grow(w, n);
    memcpy(w->buf + w->len, s, n * sizeof(wchar_t));
    w->len += n; w->buf[w->len] = 0;
}
static void wb_printf(WBUF *w, const wchar_t *fmt, ...) {
    wchar_t tmp[2048];
    va_list ap; va_start(ap, fmt);
    _vsnwprintf(tmp, 2047, fmt, ap);
    tmp[2047] = 0;
    va_end(ap);
    wb_puts(w, tmp);
}
/* append raw bytes interpreted as UTF-8 (falls back gracefully) */
static void wb_put_utf8(WBUF *w, const unsigned char *s, int n) {
    if (n <= 0) return;
    int wn = MultiByteToWideChar(CP_UTF8, 0, (const char*)s, n, NULL, 0);
    if (wn <= 0) wn = MultiByteToWideChar(CP_ACP, 0, (const char*)s, n, NULL, 0);
    if (wn <= 0) return;
    wb_grow(w, (size_t)wn);
    int got = MultiByteToWideChar(CP_UTF8, 0, (const char*)s, n, w->buf + w->len, wn);
    if (got <= 0) got = MultiByteToWideChar(CP_ACP, 0, (const char*)s, n, w->buf + w->len, wn);
    if (got > 0) { w->len += (size_t)got; }
    w->buf[w->len] = 0;
}

/* ------------------------------------------------------------------ */
/* globals                                                             */
typedef struct {
    wchar_t friendly[256];
    wchar_t desc[256];
    wchar_t ipv4[64];
    char    guid[64];
    unsigned char mac[6];
    int haveMac;
    int isUp;
} ADAPTER;

static ADAPTER g_adapters[64];
static int     g_adapterCount = 0;

static HWND g_hMain, g_hCombo, g_hGet, g_hSave, g_hResults, g_hStatus;
static HFONT g_hFontUi, g_hFontMono;
static volatile LONG g_cancel = 0;
static volatile LONG g_running = 0;
static wchar_t *g_lastResult = NULL;
static wchar_t g_tempDir[MAX_PATH];
static wchar_t g_pktmon[MAX_PATH];
static int g_selAdapter = -1;

/* ------------------------------------------------------------------ */
/* elevation                                                           */
static BOOL IsElevated(void) {
    HANDLE tok; TOKEN_ELEVATION te; DWORD n; BOOL r = FALSE;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        if (GetTokenInformation(tok, TokenElevation, &te, sizeof te, &n))
            r = te.TokenIsElevated;
        CloseHandle(tok);
    }
    return r;
}

/* enable comctl32 v6 visual styles without an embedded manifest */
static void EnableVisualStyles(void) {
    wchar_t sysdir[MAX_PATH];
    GetSystemDirectoryW(sysdir, MAX_PATH);
    ACTCTXW ac; memset(&ac, 0, sizeof ac);
    ac.cbSize = sizeof ac;
    ac.dwFlags = ACTCTX_FLAG_RESOURCE_NAME_VALID | ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID;
    ac.lpSource = L"shell32.dll";
    ac.lpAssemblyDirectory = sysdir;
    ac.lpResourceName = (LPCWSTR)124;
    HANDLE h = CreateActCtxW(&ac);
    if (h != INVALID_HANDLE_VALUE) { ULONG_PTR ck; ActivateActCtx(h, &ck); }
}

/* ------------------------------------------------------------------ */
/* run a command hidden, capture stdout+stderr                          */
static int RunCmd(const wchar_t *cmdline, char **out, DWORD *exitCode) {
    HANDLE rd = NULL, wr = NULL;
    SECURITY_ATTRIBUTES sa; sa.nLength = sizeof sa; sa.bInheritHandle = TRUE; sa.lpSecurityDescriptor = NULL;
    *out = NULL; *exitCode = (DWORD)-1;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return 0;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr; si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);

    wchar_t *mutableCmd = _wcsdup(cmdline);
    BOOL ok = CreateProcessW(NULL, mutableCmd, NULL, NULL, TRUE,
                             CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    free(mutableCmd);
    CloseHandle(wr);
    if (!ok) { CloseHandle(rd); return 0; }

    size_t cap = 16384, len = 0;
    char *buf = (char*)malloc(cap);
    DWORD got;
    for (;;) {
        if (len + 4096 > cap) { cap *= 2; buf = (char*)realloc(buf, cap); }
        if (!ReadFile(rd, buf + len, 4096, &got, NULL) || got == 0) break;
        len += got;
    }
    buf[len] = 0;
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, 30000);
    GetExitCodeProcess(pi.hProcess, exitCode);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    *out = buf;
    return 1;
}

static void RunPktmon(const wchar_t *args, char **out, DWORD *code) {
    wchar_t cmd[1024];
    _snwprintf(cmd, 1023, L"\"%s\" %s", g_pktmon, args);
    cmd[1023] = 0;
    if (!RunCmd(cmd, out, code)) { *out = _strdup(""); *code = (DWORD)-1; }
}

/* ------------------------------------------------------------------ */
/* adapters                                                            */
static void LoadAdapters(void) {
    ULONG sz = 0;
    GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, NULL, NULL, &sz);
    IP_ADAPTER_ADDRESSES *list = (IP_ADAPTER_ADDRESSES*)malloc(sz);
    if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, NULL, list, &sz) != NO_ERROR) { free(list); return; }
    for (IP_ADAPTER_ADDRESSES *a = list; a && g_adapterCount < 64; a = a->Next) {
        /* keep Ethernet (6) and Wi-Fi (71) interfaces only */
        if (a->IfType != 6 && a->IfType != 71) continue;
        ADAPTER *ad = &g_adapters[g_adapterCount];
        memset(ad, 0, sizeof *ad);
        wcsncpy(ad->friendly, a->FriendlyName ? a->FriendlyName : L"?", 255);
        wcsncpy(ad->desc, a->Description ? a->Description : L"", 255);
        if (a->AdapterName) { strncpy(ad->guid, a->AdapterName, 63); ad->guid[63] = 0; }
        if (a->PhysicalAddressLength == 6) { memcpy(ad->mac, a->PhysicalAddress, 6); ad->haveMac = 1; }
        ad->isUp = (a->OperStatus == 1);
        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next) {
            if (u->Address.lpSockaddr && u->Address.lpSockaddr->sa_family == AF_INET) {
                const unsigned char *b = (const unsigned char*)&((struct sockaddr_in*)u->Address.lpSockaddr)->sin_addr;
                _snwprintf(ad->ipv4, 63, L"%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
                break;
            }
        }
        g_adapterCount++;
    }
    free(list);
}

/* find pktmon component id for adapter MAC; returns -1 if unknown */
static int FindComponentId(const unsigned char mac[6]) {
    char *out; DWORD code;
    RunPktmon(L"comp list", &out, &code);
    char want[13];
    sprintf(want, "%02X%02X%02X%02X%02X%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    int id = -1;
    char *line = strtok(out, "\r\n");
    while (line && id < 0) {
        char copy[512]; strncpy(copy, line, 511); copy[511] = 0;
        int lineId = -1, macMatch = 0;
        char *tk = strtok(copy, " \t");
        while (tk) {
            char hex[64]; int hn = 0; int onlyHex = 1;
            for (char *p = tk; *p && hn < 63; p++) {
                if (*p == '-' || *p == ':') continue;
                if (!isxdigit((unsigned char)*p)) { onlyHex = 0; break; }
                hex[hn++] = (char)toupper((unsigned char)*p);
            }
            hex[hn] = 0;
            if (onlyHex && hn == 12 && strchr(tk, '-')) {
                if (strcmp(hex, want) == 0) macMatch = 1;
            }
            if (lineId < 0) {
                int allDigit = 1;
                for (char *p = tk; *p; p++) if (!isdigit((unsigned char)*p)) { allDigit = 0; break; }
                if (allDigit && *tk) lineId = atoi(tk);
            }
            tk = strtok(NULL, " \t");
        }
        if (macMatch && lineId >= 0) id = lineId;
        line = strtok(NULL, "\r\n");
    }
    free(out);
    return id;
}

/* ------------------------------------------------------------------ */
/* helpers for packet parsing                                          */
static unsigned be16(const unsigned char *p) { return ((unsigned)p[0] << 8) | p[1]; }
static unsigned long be32(const unsigned char *p) { return ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16) | ((unsigned long)p[2] << 8) | p[3]; }

static void fmt_mac(WBUF *w, const unsigned char *m) {
    wb_printf(w, L"%02X-%02X-%02X-%02X-%02X-%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
}
static void fmt_hex(WBUF *w, const unsigned char *p, int n, int max) {
    if (n > max) n = max;
    for (int i = 0; i < n; i++) wb_printf(w, L"%02X ", p[i]);
}

/* local MAC exclusion: frames sent by this computer itself are noise */
static unsigned char g_localMacs[64][6];
static int g_localMacCount = 0;
static int IsLocalMac(const unsigned char *m) {
    for (int i = 0; i < g_localMacCount; i++)
        if (memcmp(g_localMacs[i], m, 6) == 0) return 1;
    return 0;
}

/* summary of the first announcement, for the quick-view block */
typedef struct {
    wchar_t name[256], model[300], port[256], vlan[32], voice[32],
            duplex[32], ip[64], vtp[128], proto[64];
} SUMMARY;
static SUMMARY g_sum;

static void SumSet(wchar_t *dst, size_t cap, const wchar_t *src) {
    if (!dst[0] && src && src[0]) { wcsncpy(dst, src, cap - 1); dst[cap - 1] = 0; }
}
static void SumSetU8(wchar_t *dst, size_t cap, const unsigned char *s, int n) {
    if (dst[0] || n <= 0) return;
    int m = n < (int)cap - 1 ? n : (int)cap - 1;
    int got = MultiByteToWideChar(CP_UTF8, 0, (const char*)s, m, dst, (int)cap - 1);
    if (got <= 0) got = MultiByteToWideChar(CP_ACP, 0, (const char*)s, m, dst, (int)cap - 1);
    if (got > 0) dst[got] = 0; else dst[0] = 0;
}
static void SumSetU32(wchar_t *dst, size_t cap, unsigned long v) {
    if (dst[0]) return;
    wchar_t tmp[16]; int i = 15; tmp[15] = 0;
    do { tmp[--i] = (wchar_t)(L'0' + (v % 10)); v /= 10; } while (v && i);
    SumSet(dst, cap, tmp + i);
}
static void SumSetIp4(wchar_t *dst, size_t cap, const unsigned char *a) {
    if (dst[0]) return;
    wchar_t tmp[20]; int j = 0;
    for (int k = 0; k < 4; k++) {
        unsigned v = a[k];
        if (v >= 100) tmp[j++] = (wchar_t)(L'0' + v / 100);
        if (v >= 10)  tmp[j++] = (wchar_t)(L'0' + (v / 10) % 10);
        tmp[j++] = (wchar_t)(L'0' + v % 10);
        if (k < 3) tmp[j++] = L'.';
    }
    tmp[j] = 0;
    SumSet(dst, cap, tmp);
}
static void SumAddProto(const wchar_t *p) {
    if (!g_sum.proto[0]) { wcsncpy(g_sum.proto, p, 63); g_sum.proto[63] = 0; }
    else if (!wcsstr(g_sum.proto, p)) {
        wcsncat(g_sum.proto, L" + ", 63 - wcslen(g_sum.proto));
        wcsncat(g_sum.proto, p, 63 - wcslen(g_sum.proto));
    }
}

/* ------------------------------------------------------------------ */
/* LLDP parser                                                         */
static void ParseLLDP(WBUF *w, const unsigned char *src, const unsigned char *p, int len) {
    wb_puts(w, L"--- LLDP announcement (IEEE 802.1AB) ---\r\n");
    wb_puts(w, L"Source MAC address:  "); fmt_mac(w, src); wb_puts(w, L"\r\n");
    SumAddProto(L"LLDP");
    int off = 0;
    while (off + 2 <= len) {
        unsigned hdr = be16(p + off);
        int type = (int)(hdr >> 9);
        int tl   = (int)(hdr & 0x1FF);
        off += 2;
        if (type == 0) break;
        if (off + tl > len) break;
        const unsigned char *v = p + off;
        switch (type) {
        case 1: { /* chassis id */
            wb_puts(w, L"Chassis ID:          ");
            if (tl >= 1) {
                int st = v[0];
                if (st == 4 && tl >= 7) fmt_mac(w, v + 1);
                else if (st == 5 && tl >= 6 && v[1] == 1) wb_printf(w, L"%u.%u.%u.%u", v[2], v[3], v[4], v[5]);
                else if (st == 1 || st == 2 || st == 3 || st == 6 || st == 7) wb_put_utf8(w, v + 1, tl - 1);
                else fmt_hex(w, v + 1, tl - 1, 32);
            }
            wb_puts(w, L"\r\n");
            break; }
        case 2: { /* port id */
            wb_puts(w, L"Port ID:             ");
            if (tl >= 1) {
                int st = v[0];
                if (st == 3 && tl >= 7) fmt_mac(w, v + 1);
                else if (st == 4 && tl >= 6 && v[1] == 1) wb_printf(w, L"%u.%u.%u.%u", v[2], v[3], v[4], v[5]);
                else if (st == 1 || st == 2 || st == 5 || st == 6 || st == 7) {
                    wb_put_utf8(w, v + 1, tl - 1);
                    SumSetU8(g_sum.port, 256, v + 1, tl - 1);
                }
                else fmt_hex(w, v + 1, tl - 1, 32);
            }
            wb_puts(w, L"\r\n");
            break; }
        case 3:
            if (tl >= 2) wb_printf(w, L"Time to live:        %u seconds\r\n", be16(v));
            break;
        case 4:
            wb_puts(w, L"Port description:    "); wb_put_utf8(w, v, tl); wb_puts(w, L"\r\n");
            break;
        case 5:
            wb_puts(w, L"System name:         "); wb_put_utf8(w, v, tl); wb_puts(w, L"\r\n");
            SumSetU8(g_sum.name, 256, v, tl);
            break;
        case 6:
            wb_puts(w, L"System description:  "); wb_put_utf8(w, v, tl); wb_puts(w, L"\r\n");
            SumSetU8(g_sum.model, 300, v, tl < 120 ? tl : 120);
            break;
        case 7: { /* capabilities */
            if (tl >= 4) {
                static const wchar_t *names[8] = { L"Other", L"Repeater", L"Bridge (switch)", L"Wireless AP", L"Router", L"Telephone", L"DOCSIS device", L"Station" };
                unsigned capa = be16(v), ena = be16(v + 2);
                wb_puts(w, L"Capabilities:        ");
                int first = 1;
                for (int b = 0; b < 8; b++) if (capa & (1u << b)) { if (!first) wb_puts(w, L", "); wb_puts(w, names[b]); first = 0; }
                wb_puts(w, L"\r\n                     enabled: ");
                first = 1;
                for (int b = 0; b < 8; b++) if (ena & (1u << b)) { if (!first) wb_puts(w, L", "); wb_puts(w, names[b]); first = 0; }
                if (first) wb_puts(w, L"(none)");
                wb_puts(w, L"\r\n");
            }
            break; }
        case 8: { /* management address */
            if (tl >= 2) {
                int alen = v[0];           /* includes subtype byte */
                int st = v[1];
                if (st == 1 && alen == 5 && tl >= 6) {
                    wb_printf(w, L"Management address:  %u.%u.%u.%u\r\n", v[2], v[3], v[4], v[5]);
                    SumSetIp4(g_sum.ip, 64, v + 2);
                }
                else if (st == 2 && alen == 17 && tl >= 18) {
                    wb_puts(w, L"Management address:  ");
                    for (int i = 0; i < 16; i += 2) { if (i) wb_puts(w, L":"); wb_printf(w, L"%02x%02x", v[2 + i], v[3 + i]); }
                    wb_puts(w, L"\r\n");
                } else {
                    wb_puts(w, L"Management address:  "); fmt_hex(w, v + 2, alen - 1, 20); wb_puts(w, L"\r\n");
                }
            }
            break; }
        case 127: { /* organisation specific */
            if (tl >= 4) {
                unsigned long oui = ((unsigned long)v[0] << 16) | ((unsigned long)v[1] << 8) | v[2];
                int sub = v[3];
                const unsigned char *d = v + 4; int dl = tl - 4;
                if (oui == 0x0080C2 && sub == 1 && dl >= 2) {
                    wb_printf(w, L"Port VLAN ID:        %u\r\n", be16(d));
                    SumSetU32(g_sum.vlan, 32, be16(d));
                }
                else if (oui == 0x0080C2 && sub == 3 && dl >= 3) {
                    wb_printf(w, L"VLAN %u name:        ", be16(d));
                    wb_put_utf8(w, d + 3, d[2] <= dl - 3 ? d[2] : dl - 3);
                    wb_puts(w, L"\r\n");
                }
                else if (oui == 0x00120F && sub == 4 && dl >= 2)
                    wb_printf(w, L"Maximum frame size:  %u bytes\r\n", be16(d));
                else if (oui == 0x00120F && sub == 1 && dl >= 5) {
                    wb_printf(w, L"Auto-negotiation:    %s, %s\r\n",
                        (d[0] & 1) ? L"supported" : L"not supported",
                        (d[0] & 2) ? L"enabled" : L"disabled");
                }
                else if (oui == 0x0012BB && sub == 8 && dl >= 2) { /* TIA-MED network policy: voice vlan */
                    unsigned vid = (unsigned)(((d[0] & 0x01) << 11) | (d[1] << 3) | (d[2] >> 5));
                    if (dl >= 3 && vid) { wb_printf(w, L"Voice VLAN (MED):    %u\r\n", vid); SumSetU32(g_sum.voice, 32, vid); }
                }
                else {
                    wb_printf(w, L"Org TLV %02X-%02X-%02X/%u: ", v[0], v[1], v[2], sub);
                    fmt_hex(w, d, dl, 24);
                    wb_puts(w, L"\r\n");
                }
            }
            break; }
        default:
            wb_printf(w, L"TLV type %d (%d bytes): ", type, tl);
            fmt_hex(w, v, tl, 24);
            wb_puts(w, L"\r\n");
            break;
        }
        off += tl;
    }
    wb_puts(w, L"\r\n");
}

/* ------------------------------------------------------------------ */
/* CDP parser                                                          */
static void CdpAddresses(WBUF *w, const wchar_t *label, const unsigned char *v, int tl) {
    if (tl < 4) return;
    unsigned long count = be32(v);
    int off = 4;
    int shown = 0;
    for (unsigned long i = 0; i < count && off + 2 <= tl; i++) {
        int ptype = v[off], plen = v[off + 1];
        if (off + 2 + plen + 2 > tl) break;
        const unsigned char *proto = v + off + 2;
        int alen = (int)be16(v + off + 2 + plen);
        const unsigned char *addr = v + off + 4 + plen;
        if (off + 4 + plen + alen > tl) break;
        if (ptype == 1 && plen == 1 && proto[0] == 0xCC && alen == 4) {
            wb_printf(w, L"%s%u.%u.%u.%u\r\n", label, addr[0], addr[1], addr[2], addr[3]);
            SumSetIp4(g_sum.ip, 64, addr);
            shown = 1;
        }
        off += 4 + plen + alen;
    }
    if (!shown && count > 0) { wb_puts(w, label); wb_puts(w, L"(non-IPv4 address)\r\n"); }
}

static void ParseCDP(WBUF *w, const unsigned char *src, const unsigned char *p, int len) {
    if (len < 4) return;
    wb_puts(w, L"--- CDP announcement (Cisco Discovery Protocol) ---\r\n");
    wb_puts(w, L"Source MAC address:  "); fmt_mac(w, src); wb_puts(w, L"\r\n");
    wb_printf(w, L"CDP version:         %u\r\n", p[0]);
    wb_printf(w, L"Time to live:        %u seconds\r\n", p[1]);
    SumAddProto(p[0] == 2 ? L"CDP v2" : L"CDP");
    int off = 4;
    while (off + 4 <= len) {
        int type = (int)be16(p + off);
        int tl   = (int)be16(p + off + 2);
        if (tl < 4 || off + tl > len) break;
        const unsigned char *v = p + off + 4;
        int vl = tl - 4;
        switch (type) {
        case 0x0001:
            wb_puts(w, L"Device ID:           "); wb_put_utf8(w, v, vl); wb_puts(w, L"\r\n");
            SumSetU8(g_sum.name, 256, v, vl);
            break;
        case 0x0002: CdpAddresses(w, L"IP address:          ", v, vl); break;
        case 0x0003:
            wb_puts(w, L"Port ID:             "); wb_put_utf8(w, v, vl); wb_puts(w, L"\r\n");
            SumSetU8(g_sum.port, 256, v, vl);
            break;
        case 0x0004: {
            if (vl >= 4) {
                unsigned long c = be32(v);
                static const wchar_t *names[11] = { L"Router", L"Transparent bridge", L"Source-route bridge", L"Switch", L"Host", L"IGMP capable", L"Repeater", L"VoIP phone", L"Remotely managed", L"CVTA/STP dispute", L"Two-port MAC relay" };
                wb_puts(w, L"Capabilities:        ");
                int first = 1;
                for (int b = 0; b < 11; b++) if (c & (1ul << b)) { if (!first) wb_puts(w, L", "); wb_puts(w, names[b]); first = 0; }
                if (first) wb_puts(w, L"(none)");
                wb_puts(w, L"\r\n");
            }
            break; }
        case 0x0005: {
            wb_puts(w, L"Software version:    ");
            WBUF t; wb_init(&t); wb_put_utf8(&t, v, vl);
            for (size_t i = 0; i < t.len; i++) if (t.buf[i] == L'\n' || t.buf[i] == L'\r') t.buf[i] = L' ';
            wb_puts(w, t.buf); free(t.buf);
            wb_puts(w, L"\r\n");
            break; }
        case 0x0006:
            wb_puts(w, L"Platform:            "); wb_put_utf8(w, v, vl); wb_puts(w, L"\r\n");
            SumSetU8(g_sum.model, 300, v, vl);
            break;
        case 0x0009:
            wb_puts(w, L"VTP domain:          "); wb_put_utf8(w, v, vl); wb_puts(w, L"\r\n");
            SumSetU8(g_sum.vtp, 128, v, vl);
            break;
        case 0x000A:
            if (vl >= 2) { wb_printf(w, L"Native VLAN:         %u\r\n", be16(v)); SumSetU32(g_sum.vlan, 32, be16(v)); }
            break;
        case 0x000B:
            if (vl >= 1) {
                wb_printf(w, L"Duplex:              %s\r\n", v[0] ? L"full" : L"half");
                SumSet(g_sum.duplex, 32, v[0] ? L"Full" : L"Half");
            }
            break;
        case 0x000E:
            if (vl >= 3) { wb_printf(w, L"Voice (VoIP) VLAN:   %u\r\n", be16(v + 1)); SumSetU32(g_sum.voice, 32, be16(v + 1)); }
            break;
        case 0x0010: if (vl >= 2) wb_printf(w, L"Power consumption:   %u mW\r\n", be16(v)); break;
        case 0x0012: if (vl >= 1) wb_printf(w, L"Trust bitmap:        0x%02X\r\n", v[0]); break;
        case 0x0013: if (vl >= 1) wb_printf(w, L"Untrusted port CoS:  0x%02X\r\n", v[0]); break;
        case 0x0016: CdpAddresses(w, L"Management address:  ", v, vl); break;
        default:
            wb_printf(w, L"TLV type 0x%04X (%d bytes): ", type, vl);
            fmt_hex(w, v, vl, 24);
            wb_puts(w, L"\r\n");
            break;
        }
        off += tl;
    }
    wb_puts(w, L"\r\n");
}

/* ------------------------------------------------------------------ */
/* classify one ethernet frame; returns 1=LLDP 2=CDP 0=other           */
static int ClassifyFrame(const unsigned char *f, int len, int *payloadOff) {
    if (len < 18) return 0;
    int off = 12;
    unsigned et = be16(f + off);
    if (et == 0x8100 && len >= 22) { off += 4; et = be16(f + off); } /* VLAN tag */
    if (et == 0x88CC) { *payloadOff = off + 2; return 1; }
    if (et <= 1500) { /* 802.3 length + LLC/SNAP */
        const unsigned char *l = f + off + 2;
        if (len >= off + 2 + 8 &&
            l[0] == 0xAA && l[1] == 0xAA && l[2] == 0x03 &&
            l[3] == 0x00 && l[4] == 0x00 && l[5] == 0x0C &&
            l[6] == 0x20 && l[7] == 0x00) {
            *payloadOff = off + 2 + 8;
            return 2;
        }
    }
    return 0;
}

/* duplicate suppression: protocol + source MAC */
typedef struct { unsigned char key[7]; } SEENKEY;
static SEENKEY g_seen[32];
static int g_seenCount = 0;
static void SeenReset(void) { g_seenCount = 0; }
static int SeenBefore(int kind, const unsigned char *srcmac) {
    SEENKEY k; k.key[0] = (unsigned char)kind; memcpy(k.key + 1, srcmac, 6);
    for (int i = 0; i < g_seenCount; i++)
        if (memcmp(g_seen[i].key, k.key, 7) == 0) return 1;
    if (g_seenCount < 32) g_seen[g_seenCount++] = k;
    return 0;
}

/* handle one captured frame; returns 1 if it was a new announcement */
static int HandleFrame(const unsigned char *pkt, int plen, WBUF *out) {
    int poff = 0;
    int kind = ClassifyFrame(pkt, plen, &poff);
    if (!kind) return 0;
    if (IsLocalMac(pkt + 6)) return 0;   /* sent by this computer, not the switch */
    if (SeenBefore(kind, pkt + 6)) return 0;
    if (kind == 1) ParseLLDP(out, pkt + 6, pkt + poff, plen - poff);
    else           ParseCDP(out, pkt + 6, pkt + poff, plen - poff);
    return 1;
}

/* pcapng scan (pktmon output): returns number of new announcements     */
static int ScanPcap(const wchar_t *path, WBUF *out) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD size = GetFileSize(h, NULL);
    if (size == INVALID_FILE_SIZE || size < 12 || size > 64u * 1024 * 1024) { CloseHandle(h); return 0; }
    unsigned char *data = (unsigned char*)malloc(size);
    DWORD got = 0;
    ReadFile(h, data, size, &got, NULL);
    CloseHandle(h);
    if (got != size) { free(data); return 0; }

    int found = 0;
    DWORD off = 0;
    while (off + 12 <= size) {
        unsigned int btype, blen;
        memcpy(&btype, data + off, 4);
        memcpy(&blen,  data + off + 4, 4);
        if (blen < 12 || blen > size - off) break;
        const unsigned char *pkt = NULL; int plen = 0;
        if (btype == 6 && blen >= 32) {          /* enhanced packet block */
            unsigned int caplen;
            memcpy(&caplen, data + off + 20, 4);
            if (caplen <= blen - 32) { pkt = data + off + 28; plen = (int)caplen; }
        } else if (btype == 3 && blen >= 16) {   /* simple packet block */
            pkt = data + off + 12; plen = (int)(blen - 16);
        }
        if (pkt && plen >= 18)
            found += HandleFrame(pkt, plen, out);
        off += (blen + 3u) & ~3u;
    }
    free(data);
    return found;
}

/* ------------------------------------------------------------------ */
/* capture worker                                                      */
static void PostStatus(const wchar_t *fmt, ...) {
    wchar_t tmp[512];
    va_list ap; va_start(ap, fmt);
    _vsnwprintf(tmp, 511, fmt, ap); tmp[511] = 0;
    va_end(ap);
    PostMessageW(g_hMain, WM_APP_STATUS, 0, (LPARAM)_wcsdup(tmp));
}

/* ---------------- Npcap / WinPcap engine (preferred) ---------------- */
struct pcap_hdr_w { long tv_sec; long tv_usec; unsigned int caplen; unsigned int len; };
typedef void* (__cdecl *pcap_open_live_t)(const char*, int, int, int, char*);
typedef int   (__cdecl *pcap_next_ex_t)(void*, struct pcap_hdr_w**, const unsigned char**);
typedef void  (__cdecl *pcap_close_t)(void*);

static HMODULE LoadWpcap(void) {
    wchar_t sysdir[MAX_PATH], path[MAX_PATH];
    GetSystemDirectoryW(sysdir, MAX_PATH);
    _snwprintf(path, MAX_PATH - 1, L"%s\\Npcap", sysdir);
    SetDllDirectoryW(path);                       /* so Packet.dll resolves */
    HMODULE m = LoadLibraryW(L"wpcap.dll");       /* finds Npcap or WinPcap */
    SetDllDirectoryW(NULL);
    return m;
}

/* returns announcements found; -1 = engine not available */
static int CaptureWithNpcap(ADAPTER *ad, WBUF *det, WBUF *note) {
    HMODULE m = LoadWpcap();
    if (!m) return -1;
    pcap_open_live_t p_open  = (pcap_open_live_t)GetProcAddress(m, "pcap_open_live");
    pcap_next_ex_t   p_next  = (pcap_next_ex_t)  GetProcAddress(m, "pcap_next_ex");
    pcap_close_t     p_close = (pcap_close_t)    GetProcAddress(m, "pcap_close");
    if (!p_open || !p_next || !p_close) { FreeLibrary(m); return -1; }

    char dev[128], err[256]; err[0] = 0;
    _snprintf(dev, 127, "\\Device\\NPF_%s", ad->guid);
    void *pc = p_open(dev, 65535, 1 /* promiscuous */, 400, err);
    if (!pc) {
        wb_puts(note, L"Note: Npcap is installed but the adapter could not be opened (");
        wb_put_utf8(note, (unsigned char*)err, (int)strlen(err));
        wb_puts(note, L"). Fell back to Windows Packet Monitor.\r\n\r\n");
        FreeLibrary(m);
        return -1;
    }

    ULONGLONG start = GetTickCount64();
    ULONGLONG endAt = start + LISTEN_TOTAL_MS;
    ULONGLONG lastTick = 0;
    int found = 0;
    for (;;) {
        ULONGLONG now = GetTickCount64();
        if (now >= endAt) break;
        if (InterlockedCompareExchange(&g_cancel, 0, 0)) break;
        if (now - lastTick >= 1000) {
            lastTick = now;
            if (found)
                PostStatus(L"Announcement received. Listening %u more seconds for further announcements...", (unsigned)((endAt - now) / 1000));
            else
                PostStatus(L"Listening for link announcements (promiscuous)... about %u s remaining", (unsigned)((endAt - now) / 1000));
        }
        struct pcap_hdr_w *hdr; const unsigned char *pkt;
        int r = p_next(pc, &hdr, &pkt);
        if (r < 0) break;
        if (r == 0) continue;
        if ((int)hdr->caplen < 18) continue;
        if (HandleFrame(pkt, (int)hdr->caplen, det)) {
            found++;
            ULONGLONG grace = GetTickCount64() + LISTEN_GRACE_MS;
            ULONGLONG cap   = start + LISTEN_HARD_MS;
            endAt = grace < cap ? grace : cap;
        }
    }
    p_close(pc);
    FreeLibrary(m);
    return found;
}

/* ---------------- pktmon engine (fallback) ---------------- */
static int SleepCancellable(int seconds, int secondsAlreadyUsed) {
    for (int s = 0; s < seconds; s++) {
        int remain = LISTEN_TOTAL_MS / 1000 - secondsAlreadyUsed - s;
        if (remain < 0) remain = 0;
        PostStatus(L"Listening for link announcements... about %d s remaining", remain);
        for (int t = 0; t < 4; t++) {
            if (InterlockedCompareExchange(&g_cancel, 0, 0)) return 0;
            Sleep(250);
        }
    }
    return 1;
}

/* returns announcements found; -2 = error text already in det */
static int CaptureWithPktmon(ADAPTER *ad, WBUF *det) {
    char *out; DWORD code;
    PostStatus(L"Preparing Packet Monitor (pktmon)...");
    RunPktmon(L"stop", &out, &code); free(out);
    RunPktmon(L"filter remove", &out, &code); free(out);

    RunPktmon(L"filter add LLDP -d 0x88CC", &out, &code);
    int failFilter = (code != 0);
    char errbuf[512] = ""; if (failFilter) { strncpy(errbuf, out, 511); }
    free(out);
    RunPktmon(L"filter add CDP -m 01-00-0C-CC-CC-CC", &out, &code);
    if (code != 0 && !failFilter) { failFilter = 1; strncpy(errbuf, out, 511); }
    free(out);
    if (failFilter) {
        wb_puts(det, L"ERROR: could not configure Packet Monitor filters.\r\n\r\npktmon said:\r\n");
        wb_put_utf8(det, (unsigned char*)errbuf, (int)strlen(errbuf));
        return -2;
    }

    int compId = ad->haveMac ? FindComponentId(ad->mac) : -1;

    wchar_t etl[MAX_PATH], pcap[MAX_PATH], args[1024];
    _snwprintf(etl, MAX_PATH - 1, L"%slinkdisc.etl", g_tempDir);
    _snwprintf(pcap, MAX_PATH - 1, L"%slinkdisc.pcapng", g_tempDir);

    int found = 0, used = 0, cancelled = 0, startFail = 0;
    int totalSec = LISTEN_TOTAL_MS / 1000;
    while (used < totalSec && !found && !cancelled && !startFail) {
        int chunk = CHUNK_SECONDS;
        if (used + chunk > totalSec) chunk = totalSec - used;
        DeleteFileW(etl); DeleteFileW(pcap);

        if (compId >= 0)
            _snwprintf(args, 1023, L"start --capture --comp %d --pkt-size 0 --file-name \"%s\"", compId, etl);
        else
            _snwprintf(args, 1023, L"start --capture --pkt-size 0 --file-name \"%s\"", etl);
        RunPktmon(args, &out, &code);
        if (code != 0) {
            free(out);
            _snwprintf(args, 1023, L"start --capture --pkt-size 0 --file-name \"%s\"", etl);
            RunPktmon(args, &out, &code);
            compId = -1;
        }
        if (code != 0) {
            wb_puts(det, L"ERROR: could not start the Packet Monitor capture.\r\n\r\npktmon said:\r\n");
            wb_put_utf8(det, (unsigned char*)out, (int)strlen(out) > 1000 ? 1000 : (int)strlen(out));
            startFail = 1;
        }
        free(out);
        if (startFail) break;

        if (!SleepCancellable(chunk, used)) cancelled = 1;
        used += chunk;

        PostStatus(L"Checking received packets...");
        RunPktmon(L"stop", &out, &code); free(out);

        _snwprintf(args, 1023, L"etl2pcap \"%s\" -o \"%s\"", etl, pcap);
        RunPktmon(args, &out, &code); free(out);

        found = ScanPcap(pcap, det);
    }

    RunPktmon(L"stop", &out, &code); free(out);
    RunPktmon(L"filter remove", &out, &code); free(out);
    DeleteFileW(etl); DeleteFileW(pcap);
    if (startFail) return -2;
    return found;
}

/* ---------------- worker thread ---------------- */
static DWORD WINAPI CaptureThread(LPVOID param) {
    ADAPTER *ad = &g_adapters[g_selAdapter];
    WBUF res, det, note;
    wb_init(&res); wb_init(&det); wb_init(&note);
    memset(&g_sum, 0, sizeof g_sum);
    SeenReset();

    SYSTEMTIME st; GetLocalTime(&st);
    wb_puts(&res, L"Link Discovery Results\r\n");
    wb_puts(&res, L"======================\r\n");
    wb_printf(&res, L"Captured:      %04u-%02u-%02u %02u:%02u:%02u\r\n", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    wb_printf(&res, L"Connection:    %s\r\n", ad->friendly);
    wb_printf(&res, L"Network card:  %s\r\n", ad->desc);
    if (ad->haveMac) { wb_puts(&res, L"MAC address:   "); fmt_mac(&res, ad->mac); wb_puts(&res, L"\r\n"); }
    wb_printf(&res, L"IP address:    %s\r\n", ad->ipv4[0] ? ad->ipv4 : L"(none - not required)");

    int found = CaptureWithNpcap(ad, &det, &note);
    int engineNpcap = (found >= 0);
    if (found < 0)
        found = CaptureWithPktmon(ad, &det);

    wb_printf(&res, L"Capture via:   %s\r\n\r\n",
        engineNpcap ? L"Npcap (promiscuous mode)" : L"Windows Packet Monitor (pktmon)");
    if (note.len) wb_puts(&res, note.buf);

    if (found > 0) {
        wb_puts(&res, L"Summary\r\n");
        wb_puts(&res, L"-------\r\n");
        if (g_sum.name[0])   wb_printf(&res, L"Switch Name:        %s\r\n", g_sum.name);
        if (g_sum.model[0])  wb_printf(&res, L"Switch Model:       %s\r\n", g_sum.model);
        if (g_sum.port[0])   wb_printf(&res, L"Port Identifier:    %s\r\n", g_sum.port);
        if (g_sum.vlan[0])   wb_printf(&res, L"VLAN Identifier:    %s\r\n", g_sum.vlan);
        if (g_sum.voice[0])  wb_printf(&res, L"Voice VLAN:         %s\r\n", g_sum.voice);
        if (g_sum.duplex[0]) wb_printf(&res, L"Port Duplex:        %s\r\n", g_sum.duplex);
        if (g_sum.ip[0])     wb_printf(&res, L"Switch IP Address:  %s\r\n", g_sum.ip);
        if (g_sum.vtp[0])    wb_printf(&res, L"VTP Mgmt Domain:    %s\r\n", g_sum.vtp);
        if (g_sum.proto[0])  wb_printf(&res, L"Protocol:           %s\r\n", g_sum.proto);
        wb_puts(&res, L"\r\nDetails\r\n");
        wb_puts(&res, L"-------\r\n");
        wb_puts(&res, det.buf);
        wb_printf(&res, L"%d announcement(s) received.\r\n", found);
    } else if (found == -2) {
        wb_puts(&res, det.buf);
    } else if (InterlockedCompareExchange(&g_cancel, 0, 0)) {
        wb_puts(&res, L"Capture cancelled by user. No announcement received.\r\n");
    } else {
        wb_puts(&res, L"No CDP or LLDP announcement was received within 60 seconds.\r\n\r\n"
                      L"Things to check:\r\n"
                      L"  (i)   the adapter is connected to a switch port (link light on)\r\n"
                      L"  (ii)  LLDP or CDP is enabled on the switch (Huawei: 'lldp enable';\r\n"
                      L"        Cisco: 'cdp run' / 'lldp run')\r\n"
                      L"  (iii) announcement intervals can be 30-60 s; try once more\r\n"
                      L"  (iv)  Wi-Fi access points normally do not forward CDP/LLDP, so\r\n"
                      L"        use the wired adapter for switch diagnostics\r\n"
                      L"  (v)   intermediate devices (unmanaged switches, some docks) may\r\n"
                      L"        consume or drop discovery frames\r\n");
        if (!engineNpcap)
            wb_puts(&res, L"  (vi)  without Npcap, some network cards drop CDP multicast\r\n"
                          L"        before Windows sees it; installing Npcap (also included\r\n"
                          L"        with Wireshark) enables promiscuous capture\r\n");
    }

    free(det.buf); free(note.buf);
    PostMessageW(g_hMain, WM_APP_DONE, (WPARAM)(found > 0 ? found : 0), (LPARAM)res.buf);
    return 0;
}

/* ------------------------------------------------------------------ */
/* save                                                                */
static void SaveResults(void) {
    if (!g_lastResult) return;
    wchar_t fname[MAX_PATH];
    SYSTEMTIME st; GetLocalTime(&st);
    _snwprintf(fname, MAX_PATH - 1, L"LinkData_%04u%02u%02u_%02u%02u%02u.txt", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);

    OPENFILENAMEW ofn; memset(&ofn, 0, sizeof ofn);
    ofn.lStructSize = sizeof ofn;
    ofn.hwndOwner = g_hMain;
    ofn.lpstrFilter = L"Text files (*.txt)\0*.txt\0All files (*.*)\0*.*\0";
    ofn.lpstrFile = fname;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = L"txt";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&ofn)) return;

    int need = WideCharToMultiByte(CP_UTF8, 0, g_lastResult, -1, NULL, 0, NULL, NULL);
    char *u8 = (char*)malloc(need + 3);
    u8[0] = (char)0xEF; u8[1] = (char)0xBB; u8[2] = (char)0xBF; /* BOM so Notepad shows UTF-8 */
    WideCharToMultiByte(CP_UTF8, 0, g_lastResult, -1, u8 + 3, need, NULL, NULL);
    HANDLE h = CreateFileW(fname, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr;
        WriteFile(h, u8, (DWORD)(need + 2), &wr, NULL);
        CloseHandle(h);
        SetWindowTextW(g_hStatus, L"Link data saved.");
    } else {
        MessageBoxW(g_hMain, L"Could not write the file.", L"Save Link Data", MB_ICONERROR);
    }
    free(u8);
}

/* ------------------------------------------------------------------ */
/* UI                                                                  */
static void Relayout(HWND hwnd) {
    RECT rc; GetClientRect(hwnd, &rc);
    int w = rc.right, hgt = rc.bottom, m = 12;
    MoveWindow(GetDlgItem(hwnd, 100), m, m + 4, 150, 22, TRUE);
    MoveWindow(g_hCombo, m + 155, m, w - m * 2 - 155, 400, TRUE);
    MoveWindow(g_hGet, m, m + 36, 130, 30, TRUE);
    MoveWindow(g_hSave, m + 140, m + 36, 130, 30, TRUE);
    MoveWindow(GetDlgItem(hwnd, 101), m, m + 78, 150, 20, TRUE);
    MoveWindow(g_hResults, m, m + 100, w - m * 2, hgt - m * 2 - 100 - 28, TRUE);
    MoveWindow(g_hStatus, m, hgt - m - 20, w - m * 2 - 260, 20, TRUE);
    MoveWindow(GetDlgItem(hwnd, IDC_CREDIT), w - m - 250, hgt - m - 20, 250, 20, TRUE);
}

static void StartCapture(HWND hwnd) {
    int sel = (int)SendMessageW(g_hCombo, CB_GETCURSEL, 0, 0);
    if (sel < 0 || sel >= g_adapterCount) {
        MessageBoxW(hwnd, L"Please select a network connection first.", L"Link Discovery", MB_ICONINFORMATION);
        return;
    }
    g_selAdapter = sel;
    InterlockedExchange(&g_cancel, 0);
    InterlockedExchange(&g_running, 1);
    SetWindowTextW(g_hGet, L"Cancel");
    EnableWindow(g_hSave, FALSE);
    EnableWindow(g_hCombo, FALSE);
    SetWindowTextW(g_hResults, L"");
    HANDLE t = CreateThread(NULL, 0, CaptureThread, NULL, 0, NULL);
    if (t) CloseHandle(t);
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_COMMAND:
        if (LOWORD(wp) == IDC_GET) {
            if (InterlockedCompareExchange(&g_running, 0, 0)) {
                InterlockedExchange(&g_cancel, 1);
                SetWindowTextW(g_hStatus, L"Cancelling...");
            } else {
                StartCapture(hwnd);
            }
        } else if (LOWORD(wp) == IDC_SAVE) {
            SaveResults();
        }
        return 0;
    case WM_APP_STATUS: {
        wchar_t *s = (wchar_t*)lp;
        SetWindowTextW(g_hStatus, s);
        free(s);
        return 0; }
    case WM_APP_DONE: {
        wchar_t *s = (wchar_t*)lp;
        free(g_lastResult);
        g_lastResult = s;
        SetWindowTextW(g_hResults, s);
        InterlockedExchange(&g_running, 0);
        SetWindowTextW(g_hGet, L"Get Link Data");
        EnableWindow(g_hCombo, TRUE);
        EnableWindow(g_hSave, TRUE);
        SetWindowTextW(g_hStatus, wp ? L"Announcement received." : L"Finished.");
        return 0; }
    case WM_SIZE:
        Relayout(hwnd);
        return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO *mm = (MINMAXINFO*)lp;
        mm->ptMinTrackSize.x = 560; mm->ptMinTrackSize.y = 420;
        return 0; }
    case WM_CLOSE:
        if (InterlockedCompareExchange(&g_running, 0, 0)) {
            InterlockedExchange(&g_cancel, 1);
            Sleep(300);
        }
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY: {
        /* safety: make sure pktmon is not left running */
        char *out; DWORD code;
        RunPktmon(L"stop", &out, &code); free(out);
        RunPktmon(L"filter remove", &out, &code); free(out);
        PostQuitMessage(0);
        return 0; }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, PWSTR cmdline, int nShow) {
    /* self-elevate: administrative rights are required */
    if (!IsElevated()) {
        wchar_t self[MAX_PATH];
        GetModuleFileNameW(NULL, self, MAX_PATH);
        HINSTANCE r = ShellExecuteW(NULL, L"runas", self, NULL, NULL, SW_SHOWNORMAL);
        if ((INT_PTR)r <= 32)
            MessageBoxW(NULL, L"This program needs administrative rights to read link announcements.\r\nPlease accept the elevation prompt or run it as administrator.", L"Link Discovery Client", MB_ICONERROR);
        return 0;
    }

    /* per-monitor DPI awareness (best effort, no manifest needed) */
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (u32) {
        typedef BOOL (WINAPI *SPDAC)(HANDLE);
        SPDAC f = (SPDAC)GetProcAddress(u32, "SetProcessDpiAwarenessContext");
        if (f) f((HANDLE)-4); /* PER_MONITOR_AWARE_V2 */
    }

    EnableVisualStyles();
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES };
    InitCommonControlsEx(&icc);

    /* locate pktmon (fallback engine) */
    wchar_t sysdir[MAX_PATH];
    GetSystemDirectoryW(sysdir, MAX_PATH);
    _snwprintf(g_pktmon, MAX_PATH - 1, L"%s\\pktmon.exe", sysdir);

    /* temp dir */
    GetTempPathW(MAX_PATH, g_tempDir);
    wcsncat(g_tempDir, L"LinkDiscovery\\", MAX_PATH - wcslen(g_tempDir) - 1);
    CreateDirectoryW(g_tempDir, NULL);

    LoadAdapters();
    /* remember every local MAC so the computer's own frames are ignored */
    for (int i = 0; i < g_adapterCount && g_localMacCount < 64; i++)
        if (g_adapters[i].haveMac) {
            memcpy(g_localMacs[g_localMacCount], g_adapters[i].mac, 6);
            g_localMacCount++;
        }

    WNDCLASSW wc; memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(1)); /* embedded icon */
    if (!wc.hIcon) wc.hIcon = LoadIconW(NULL, IDI_APPLICATION);
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"LinkDiscoveryMain";
    RegisterClassW(&wc);

    g_hMain = CreateWindowExW(0, L"LinkDiscoveryMain",
        L"Link Discovery Client  -  CDP / LLDP",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 780, 620,
        NULL, NULL, hInst, NULL);

    g_hFontUi   = CreateFontW(-15, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    g_hFontMono = CreateFontW(-15, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Consolas");

    HWND lbl = CreateWindowExW(0, L"STATIC", L"Network Connection:", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, g_hMain, (HMENU)100, hInst, NULL);
    g_hCombo = CreateWindowExW(0, WC_COMBOBOXW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL, 0, 0, 0, 0, g_hMain, (HMENU)IDC_COMBO, hInst, NULL);
    g_hGet   = CreateWindowExW(0, L"BUTTON", L"Get Link Data", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 0, 0, 0, 0, g_hMain, (HMENU)IDC_GET, hInst, NULL);
    g_hSave  = CreateWindowExW(0, L"BUTTON", L"Save Link Data", WS_CHILD | WS_VISIBLE | WS_TABSTOP, 0, 0, 0, 0, g_hMain, (HMENU)IDC_SAVE, hInst, NULL);
    HWND lbl2 = CreateWindowExW(0, L"STATIC", L"Results:", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, g_hMain, (HMENU)101, hInst, NULL);
    g_hResults = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL, 0, 0, 0, 0, g_hMain, (HMENU)IDC_RESULTS, hInst, NULL);
    g_hStatus = CreateWindowExW(0, L"STATIC", L"Ready. Select an adapter and click \"Get Link Data\".", WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, g_hMain, (HMENU)IDC_STATUS, hInst, NULL);
    HWND lblCredit = CreateWindowExW(0, L"STATIC", L"Link Discovery Client - v1.0 - Collin A - 2026", WS_CHILD | WS_VISIBLE | SS_RIGHT, 0, 0, 0, 0, g_hMain, (HMENU)IDC_CREDIT, hInst, NULL);

    SendMessageW(lbl, WM_SETFONT, (WPARAM)g_hFontUi, TRUE);
    SendMessageW(lbl2, WM_SETFONT, (WPARAM)g_hFontUi, TRUE);
    SendMessageW(g_hCombo, WM_SETFONT, (WPARAM)g_hFontUi, TRUE);
    SendMessageW(g_hGet, WM_SETFONT, (WPARAM)g_hFontUi, TRUE);
    SendMessageW(g_hSave, WM_SETFONT, (WPARAM)g_hFontUi, TRUE);
    SendMessageW(g_hResults, WM_SETFONT, (WPARAM)g_hFontMono, TRUE);
    SendMessageW(g_hStatus, WM_SETFONT, (WPARAM)g_hFontUi, TRUE);
    SendMessageW(lblCredit, WM_SETFONT, (WPARAM)g_hFontUi, TRUE);
    SendMessageW(g_hResults, EM_SETLIMITTEXT, 4 * 1024 * 1024, 0);

    for (int i = 0; i < g_adapterCount; i++) {
        wchar_t item[560];
        _snwprintf(item, 559, L"%s  -  %s%s", g_adapters[i].friendly, g_adapters[i].desc, g_adapters[i].isUp ? L"" : L"  [down]");
        item[559] = 0;
        SendMessageW(g_hCombo, CB_ADDSTRING, 0, (LPARAM)item);
    }
    /* preselect the first wired adapter that is up, else first up adapter */
    int pre = -1;
    for (int i = 0; i < g_adapterCount; i++)
        if (g_adapters[i].isUp && !wcsstr(g_adapters[i].desc, L"Virtual") && !wcsstr(g_adapters[i].desc, L"Hyper-V") && !wcsstr(g_adapters[i].desc, L"VMware") && !wcsstr(g_adapters[i].desc, L"Wi-Fi") && !wcsstr(g_adapters[i].desc, L"Wireless")) { pre = i; break; }
    if (pre < 0)
        for (int i = 0; i < g_adapterCount; i++)
            if (g_adapters[i].isUp) { pre = i; break; }
    if (pre >= 0) SendMessageW(g_hCombo, CB_SETCURSEL, pre, 0);
    if (g_adapterCount == 0)
        SetWindowTextW(g_hStatus, L"No Ethernet or Wi-Fi adapter was found on this computer.");

    EnableWindow(g_hSave, FALSE);
    Relayout(g_hMain);
    ShowWindow(g_hMain, nShow);
    UpdateWindow(g_hMain);

    MSG m;
    while (GetMessageW(&m, NULL, 0, 0)) {
        if (!IsDialogMessageW(g_hMain, &m)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    return 0;
}
