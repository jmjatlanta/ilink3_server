#include <csignal>
#include <cstring>

#include "test_framework.h"

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);
    const char* filter = argc > 1 ? argv[1] : nullptr;
    int failed = 0, run = 0;
    for (const auto& t : testing::registry()) {
        if (filter && !std::strstr(t.name, filter)) continue;
        ++run;
        try {
            t.fn();
            std::cout << "[  OK  ] " << t.name << std::endl;
        } catch (const testing::Failure& f) {
            ++failed;
            std::cout << "[ FAIL ] " << t.name << "\n         " << f.message << std::endl;
        } catch (const std::exception& e) {
            ++failed;
            std::cout << "[ FAIL ] " << t.name << "\n         exception: " << e.what() << std::endl;
        }
    }
    std::cout << run - failed << "/" << run << " tests passed" << std::endl;
    return failed == 0 ? 0 : 1;
}
