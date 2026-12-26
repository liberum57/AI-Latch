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

// Disposable CI only. The target is always the adjacent synthetic client.
static void check(DWORD status) {
    if (status) throw std::runtime_error("Windows error " + std::to_string(status));
}
struct Session {
    HANDLE engine = nullptr;
    FWP_BYTE_BLOB *app = nullptr;
    ~Session() {
        if (engine) FwpmEngineClose0(engine);
        if (app) FwpmFreeMemory0(reinterpret_cast<void**>(&app));
    }
    void open(bool dynamic, bool next) {
        wchar_t file[MAX_PATH] = {};
        DWORD n = GetModuleFileNameW(nullptr, file, MAX_PATH);
        if (!n || n >= MAX_PATH) throw std::runtime_error("Unexpected path");
        std::wstring dir(file);
        dir.resize(dir.find_last_of(L'\\')+1);
        if (next) dir += L"vNext\\";
        check(FwpmGetAppIdFromFileName0((dir + L"GuardTestClient.exe").c_str(), &app));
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
        rule.numFilterConditions = trusted ? 2 : 1;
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
        const bool transient = kind == L"dynamic";
        s.open(transient, kind == L"refresh");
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
        if (kind == L"cleanup") {
            for (auto key : {v4, v6, next4, next6}) {
                DWORD status = FwpmFilterDeleteByKey0(s.engine, &key);
                if (status != ERROR_SUCCESS && status != static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND))
                    check(status);
            }
            return 0;
        }
        const bool suffix = kind == L"suffix";
        if (!transient && !suffix && kind != L"persistent") return 2;
        NET_LUID luid = {};
        check(ConvertInterfaceIndexToLuid(static_cast<NET_IFINDEX>(_wtoi(argv[1])), &luid));
        // The initial baseline and ordinary control must remain reachable.
        check(FwpmTransactionBegin0(s.engine, 0));
        s.blockExcept(FWPM_LAYER_ALE_AUTH_CONNECT_V4, luid.Value, transient ? nullptr : &v4, suffix);
        s.blockExcept(FWPM_LAYER_ALE_AUTH_CONNECT_V6, luid.Value, transient ? nullptr : &v6, suffix);
        check(FwpmTransactionCommit0(s.engine));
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
