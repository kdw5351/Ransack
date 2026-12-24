int main(int argc, char** argv) {
    if (argc > 2) return 64;
    int mode = 0;
    if (argc == 2) {
        if (!argv[1][0] || argv[1][1] || argv[1][0] < '0' || argv[1][0] > '3') return 64;
        mode = argv[1][0] - '0';
    }
#if !defined(ALLOW_BYPASS) && !defined(APP_SELECT)
    if (mode > 1) return 64;
#endif
    const Input& in = target[mode & 1];
    Output one{}, two{};
    std::fprintf(stderr, "begin %d\n", mode);
    try {
        if (!execute(in, auxiliary[mode & 1], mode > 1, one, two)) return 65;
    } catch (...) {
        return 66;
    }
    if (!one.size || one.size > sizeof one.data || two.size > sizeof two.data) return 67;
    if (_isatty(_fileno(stdout))) {
        std::printf("Vector %d complete (%u + %u bytes)\n", mode, one.size, two.size);
    } else {
        if (_setmode(_fileno(stdout), _O_BINARY) == -1) return 68;
        const uint32_t header[] = {0x31305447, static_cast<uint32_t>(mode), one.size, two.size};
        if (std::fwrite(header, 1, sizeof header, stdout) != sizeof header ||
            std::fwrite(one.data, 1, one.size, stdout) != one.size ||
            std::fwrite(two.data, 1, two.size, stdout) != two.size ||
            std::fflush(stdout) != 0) return 69;
    }
    std::fprintf(stderr, "end %d\n", mode);
    return 0;
}
