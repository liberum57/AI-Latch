#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <initguid.h>
#include <fwpmu.h>
#include <cstdlib>
#include <iostream>
#include <string>
#include <stdexcept>
#pragma comment(lib,"Fwpuclnt.lib")
#pragma comment(lib,"Iphlpapi.lib")

// Disposable CI only. Fixed test names and a dedicated lab core.
static void check(DWORD status) {
    if (status) throw std::runtime_error("Windows error " + std::to_string(status));
}
static GUID coreKey(unsigned char slot) {
    return GUID{0x0138a1aa,0x8521,0x4b92,{0xae,0x10,0x32,0x9a,0xe1,0x22,0xc1,slot}};
}
struct Session {
    HANDLE engine = nullptr;
    FWP_BYTE_BLOB *app = nullptr;
    ~Session() {
        if (engine) FwpmEngineClose0(engine);
        if (app) FwpmFreeMemory0(reinterpret_cast<void**>(&app));
    }
    void open(bool dynamic, bool next, bool core) {
        wchar_t file[MAX_PATH] = {};
        DWORD n = GetModuleFileNameW(nullptr, file, MAX_PATH);
        if (!n || n >= MAX_PATH) throw std::runtime_error("Unexpected path");
        std::wstring dir(file);
        dir.resize(dir.find_last_of(L'\\')+1);
        if (next) dir += L"vNext\\";
        check(FwpmGetAppIdFromFileName0((dir + (core ? L"GuardLabCore.exe" : L"GuardTestClient.exe")).c_str(), &app));
        FWPM_SESSION0 session = {};
        session.flags = dynamic ? FWPM_SESSION_FLAG_DYNAMIC : 0;
        check(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine));
    }
    void blockExcept(const GUID &layer, UINT64 trusted, const GUID *key, bool suffix=false) {
        FWPM_FILTER_CONDITION0 c[2] = {};
        c[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
        c[0].matchType = FWP_MATCH_EQUAL;
        c[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
        c[0].conditionValue.byteBlob = app;
        wchar_t leaf[] = L"\\guardtestclient.exe";
        FWP_BYTE_BLOB tail = {sizeof(leaf), reinterpret_cast<UINT8*>(leaf)};
        if (suffix) {
            c[0].matchType = FWP_MATCH_PREFIX; // Windows matches a string suffix
            c[0].conditionValue.byteBlob = &tail;
        }
        c[1].fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
        c[1].matchType = FWP_MATCH_NOT_EQUAL;
        c[1].conditionValue.type = FWP_UINT64;
        c[1].conditionValue.uint64 = &trusted;
        add(layer, c, trusted ? 2 : 1, key);
    }
    void restrictEndpoint(bool pinnedClient, bool loopbackOnly=false) {
        // Independent blocks implement AND for the allowed tuple. No permit overrides.
        FWPM_FILTER_CONDITION0 c[2] = {};
        c[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
        c[0].matchType = FWP_MATCH_EQUAL;
        c[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
        c[0].conditionValue.byteBlob = app;
        wchar_t leaf[] = L"\\guardtestclient.exe";
        FWP_BYTE_BLOB tail = {sizeof(leaf), reinterpret_cast<UINT8*>(leaf)};
        if (pinnedClient) {
            c[0].matchType = FWP_MATCH_PREFIX;
            c[0].conditionValue.byteBlob = &tail;
        }
        GUID keys[] = {coreKey(0),coreKey(1),coreKey(2),coreKey(3)};
        add(FWPM_LAYER_ALE_AUTH_CONNECT_V6, c, 1, &keys[0]);
        c[1].matchType = FWP_MATCH_NOT_EQUAL;
        c[1].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        c[1].conditionValue.type = FWP_UINT32;
        c[1].conditionValue.uint32 = 0x7f000001;
        add(FWPM_LAYER_ALE_AUTH_CONNECT_V4, c, 2, &keys[1]);
        // The two mock upstreams and the dedicated listener share one IPv4 host.
        if (loopbackOnly) return;
        c[1].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        c[1].conditionValue.type = FWP_UINT16;
        c[1].conditionValue.uint16 = pinnedClient ? 38654 : 38651;
        add(FWPM_LAYER_ALE_AUTH_CONNECT_V4, c, 2, &keys[2]);
        c[1].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        c[1].conditionValue.type = FWP_UINT8;
        c[1].conditionValue.uint8 = IPPROTO_TCP;
        add(FWPM_LAYER_ALE_AUTH_CONNECT_V4, c, 2, &keys[3]);
    }
    void add(const GUID &layer, FWPM_FILTER_CONDITION0 *c, UINT32 count, const GUID *key) {
        FWPM_FILTER0 rule = {};
        wchar_t label[] = L"Guard isolated loopback test";
        rule.displayData.name = label;
        rule.layerKey = layer;
        if (key) {
            rule.filterKey = *key;
            rule.flags = FWPM_FILTER_FLAG_PERSISTENT;
        }
        rule.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
        rule.action.type = FWP_ACTION_BLOCK;
        rule.weight.type = FWP_EMPTY;
        rule.numFilterConditions = count;
        rule.filterCondition = c;
        check(FwpmFilterAdd0(engine, &rule, nullptr, nullptr));
    }
};

int wmain(int argc, wchar_t **argv) {
    wchar_t runner[64] = {};
    if (argc != 4 || !GetEnvironmentVariableW(L"GITHUB_ACTIONS", nullptr, 0) ||
        !GetEnvironmentVariableW(L"RUNNER_ENVIRONMENT", runner, 64) ||
        std::wstring(runner) != L"github-hosted") return 2;
    try {
        Session s;
        const std::wstring kind(argv[3]);
        const bool transient = kind == L"dynamic" || kind == L"moving";
        const bool core = kind == L"core" || kind == L"local-only";
        s.open(transient, kind == L"refresh", core);
        GUID v4 = {0x22f01eaa,0x185a,0x469e,{0x8a,0x89,0x14,0x20,0x25,0x51,0x7a,0x31}};
        GUID v6 = v4;
        v6.Data4[7]++;
        GUID next4 = v4, next6 = v6;
        next4.Data4[7] += 2;
        next6.Data4[7] += 2;
        if (kind == L"refresh") {
            check(FwpmTransactionBegin0(s.engine, 0));
            // No verified interface during migration. Keep the old pair until validation.
            s.blockExcept(FWPM_LAYER_ALE_AUTH_CONNECT_V4, 0, &next4);
            s.blockExcept(FWPM_LAYER_ALE_AUTH_CONNECT_V6, 0, &next6);
            check(FwpmTransactionCommit0(s.engine));
            return 0;
        }
        if (kind == L"pin") {
            check(FwpmTransactionBegin0(s.engine, 0));
            s.restrictEndpoint(true);
            check(FwpmTransactionCommit0(s.engine));
            return 0;
        }
        if (kind == L"hold") {
            check(FwpmTransactionBegin0(s.engine, 0));
            s.blockExcept(FWPM_LAYER_ALE_AUTH_CONNECT_V4, 0, &next4, true);
            s.blockExcept(FWPM_LAYER_ALE_AUTH_CONNECT_V6, 0, &next6, true);
            check(FwpmTransactionCommit0(s.engine));
            return 0;
        }
        if (kind == L"activate" || kind == L"abort-activation") {
            // Both hold filters must exist. Never remove a hold in a separate commit.
            NET_LUID id = {};
            check(ConvertInterfaceIndexToLuid(static_cast<NET_IFINDEX>(_wtoi(argv[1])), &id));
            if (!id.Value) return 2;
            check(FwpmTransactionBegin0(s.engine, 0));
            check(FwpmFilterDeleteByKey0(s.engine, &next4));
            check(FwpmFilterDeleteByKey0(s.engine, &next6));
            s.blockExcept(FWPM_LAYER_ALE_AUTH_CONNECT_V4, id.Value, &v4, true);
            if (kind == L"abort-activation") {
                check(FwpmTransactionAbort0(s.engine));
                return 0;
            }
            s.blockExcept(FWPM_LAYER_ALE_AUTH_CONNECT_V6, id.Value, &v6, true);
            check(FwpmTransactionCommit0(s.engine));
            return 0;
        }
        if (kind == L"cleanup") {
            check(FwpmTransactionBegin0(s.engine, 0));
            for (auto key : {v4, v6, next4, next6, coreKey(0), coreKey(1), coreKey(2), coreKey(3)}) {
                DWORD status = FwpmFilterDeleteByKey0(s.engine, &key);
                if (status != ERROR_SUCCESS && status != static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND))
                    check(status);
            }
            check(FwpmTransactionCommit0(s.engine));
            return 0;
        }
        const bool suffix = kind == L"suffix" || kind == L"moving";
        if (!core && !transient && !suffix && kind != L"persistent") return 2;
        NET_LUID luid = {};
        if (!core) check(ConvertInterfaceIndexToLuid(static_cast<NET_IFINDEX>(_wtoi(argv[1])), &luid));
        // The initial baseline and ordinary control must remain reachable.
        check(FwpmTransactionBegin0(s.engine, 0));
        if (core) s.restrictEndpoint(false, kind == L"local-only");
        else {
            s.blockExcept(FWPM_LAYER_ALE_AUTH_CONNECT_V4, luid.Value, transient ? nullptr : &v4, suffix);
            s.blockExcept(FWPM_LAYER_ALE_AUTH_CONNECT_V6, luid.Value, transient ? nullptr : &v6, suffix);
        }
        check(FwpmTransactionCommit0(s.engine));
        if (core) return 0;
        std::cout << "READY" << std::endl;
        HANDLE done = OpenEventW(SYNCHRONIZE, FALSE, argv[2]);
        if (!done) return 3;
        DWORD state = WaitForSingleObject(done, 45000);
        CloseHandle(done);
        return state == WAIT_OBJECT_0 ? 0 : 4;
    } catch (const std::exception &e) {
        std::cerr << e.what() << std::endl;
        return 1;
    }
}
