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

// Isolated test controller only. No arbitrary target, no persistent objects.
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
    void open() {
        wchar_t file[MAX_PATH] = {};
        DWORD n = GetModuleFileNameW(nullptr, file, MAX_PATH);
        if (!n || n >= MAX_PATH) throw std::runtime_error("Unexpected path");
        std::wstring dir(file);
        dir.resize(dir.find_last_of(L'\\')+1);
        check(FwpmGetAppIdFromFileName0((dir + L"GuardTestClient.exe").c_str(), &app));
        FWPM_SESSION0 session = {};
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        check(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine));
    }
    void blockExcept(const GUID &layer, UINT64 trusted) {
        FWPM_FILTER_CONDITION0 c[2] = {};
        c[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
        c[0].matchType = FWP_MATCH_EQUAL;
        c[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
        c[0].conditionValue.byteBlob = app;
        c[1].fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
        c[1].matchType = FWP_MATCH_NOT_EQUAL;
        c[1].conditionValue.type = FWP_UINT64;
        c[1].conditionValue.uint64 = &trusted;
        FWPM_FILTER0 rule = {};
        wchar_t label[] = L"Guard isolated loopback test";
        rule.displayData.name = label;
        rule.layerKey = layer;
        rule.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
        rule.action.type = FWP_ACTION_BLOCK;
        rule.weight.type = FWP_EMPTY;
        rule.numFilterConditions = 2;
        rule.filterCondition = c;
        check(FwpmFilterAdd0(engine, &rule, nullptr, nullptr));
    }
};

int wmain(int argc, wchar_t **argv) {
    if (argc != 3 || !GetEnvironmentVariableW(L"GITHUB_ACTIONS", nullptr, 0)) return 2;
    try {
        Session s;
        s.open();
        NET_LUID luid = {};
        check(ConvertInterfaceIndexToLuid(static_cast<NET_IFINDEX>(_wtoi(argv[1])), &luid));
        // The initial baseline and ordinary control must remain reachable.
        check(FwpmTransactionBegin0(s.engine, 0));
        s.blockExcept(FWPM_LAYER_ALE_AUTH_CONNECT_V4, luid.Value);
        s.blockExcept(FWPM_LAYER_ALE_AUTH_CONNECT_V6, luid.Value);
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
