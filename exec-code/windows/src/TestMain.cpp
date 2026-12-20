#include "../common/CommunicationNamedPipes.h"

extern "C" __declspec(dllexport) void __cdecl start(const char* pipeName) {
    try {
        if (!pipeName || !*pipeName) return;
        CommunicationNamedPipes pipe(pipeName, {});
        const std::vector<byte> configuration = pipe.connect();
        if (!pipe.isConnected()) return;
        // Simple echo loop - just heartbeat
        while (pipe.isConnected()) {
            std::vector<byte> metadata = pipe.getMetadata();
            if (!pipe.isConnected() || metadata.empty()) break;
            std::vector<byte> data = pipe.getDataToSend();
            Sleep(5000);
        }
    } catch (...) {
    }
}
