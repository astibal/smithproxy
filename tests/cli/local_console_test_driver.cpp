#include <service/cli/local_console.hpp>

#include <filesystem>
#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    if(argc != 4) {
        std::cerr << "usage: local-console-driver AUTH-SOCKET CLI-SOCKET USER\n";
        return 2;
    }
    return sx::comm::cli::run_local_console({
        std::filesystem::path(argv[1]),
        std::filesystem::path(argv[2]),
        std::string(argv[3]),
    });
}
