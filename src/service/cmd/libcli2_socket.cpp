#include "libcli2_socket.hpp"

#include "cli_socket_io.hpp"

#include <algorithm>
#include <cerrno>
#include <optional>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace {

// The socket editor is reachable before authentication.  Keep one partial
// line bounded so an idle local client cannot grow memory indefinitely (and
// make redraw cost quadratic) merely by withholding the newline.
constexpr std::size_t max_input_line_size = 4096;

std::string common_prefix(const std::vector<libcli2::CompletionItem>& items) {
    if (items.empty()) return {};
    std::string prefix = items.front().value;
    for (std::size_t i = 1; i < items.size(); ++i) {
        const auto mismatch = std::mismatch(prefix.begin(), prefix.end(), items[i].value.begin(), items[i].value.end());
        prefix.erase(static_cast<std::size_t>(mismatch.first - prefix.begin()));
    }
    return prefix;
}

class SocketEditor {
public:
    SocketEditor(libcli2::FdTransport& transport, libcli2::Cli& cli, libcli2::Context& context,
                 std::function<int(libcli2::Context&)>& regular)
        : transport_(transport), cli_(cli), context_(context), regular_(regular) {}

    bool read_line(const std::string& prompt, std::string& line, bool echo = true) {
        line.clear();
        std::size_t cursor = 0, history_index = history_.size();
        std::string saved_line;
        if (!sx::cli::write_all(transport_, prompt)) return false;
        while (true) {
            pollfd descriptor{transport_.input_fd(), POLLIN, 0};
            const int ready = ::poll(&descriptor, 1, 1000);
            if (ready < 0) { if (errno == EINTR) continue; return false; }
            if (ready == 0) {
                if (regular_ && regular_(context_) != 0) return false;
                if (echo && !redraw(prompt, line, cursor)) return false;
                continue;
            }
            unsigned char key = 0;
            if (transport_.read_some(&key, 1) != 1) return false;
            if (key == '\r' || key == '\n') {
                if (key == '\r') consume_lf();
                sx::cli::write_all(transport_, "\r\n");
                if (echo && !line.empty() && (history_.empty() || history_.back() != line)) history_.push_back(line);
                return true;
            }
            if (!echo) {
                if (key == 127 || key == 8) { if (!line.empty()) line.pop_back(); }
                else if (key >= 32) {
                    // Passwords are untrusted pre-authentication input too.
                    if (line.size() >= max_input_line_size) return false;
                    line.push_back(static_cast<char>(key));
                }
                continue;
            }
            if (key == 4 && line.empty()) return false;
            if (key == 1) cursor = 0;
            else if (key == 5) cursor = line.size();
            else if (key == 21) { line.erase(0, cursor); cursor = 0; }
            else if (key == 127 || key == 8) { if (cursor > 0) line.erase(--cursor, 1); }
            else if (key == '\t') complete(line, cursor);
            else if (key == '?') show_help(line, cursor);
            else if (key == 27) {
                const auto sequence = read_arrow_sequence();
                if (!sequence) return false;
                const char arrow = sequence->back();
                const bool control = sequence->size() == 5 && (*sequence)[3] >= '5';
                if (arrow == 'C') cursor = control ? next_word(line, cursor) : std::min(cursor + 1, line.size());
                if (arrow == 'D') cursor = control ? previous_word(line, cursor) : cursor - std::min(cursor, std::size_t{1});
                if (arrow == 'A' && !history_.empty() && history_index > 0) {
                    if (history_index == history_.size()) saved_line = line;
                    line = history_[--history_index]; cursor = line.size();
                }
                if (arrow == 'B' && history_index < history_.size()) {
                    ++history_index; line = history_index == history_.size() ? saved_line : history_[history_index];
                    cursor = line.size();
                }
            } else if (key >= 32) {
                if (line.size() >= max_input_line_size) return false;
                line.insert(cursor++, 1, static_cast<char>(key));
            }
            if(!redraw(prompt, line, cursor)) return false;
        }
    }

private:
    std::optional<std::string> read_arrow_sequence() {
        unsigned char bytes[5]{};
        if(!read_exact(bytes, 2) || bytes[0] != '[') return std::nullopt;
        const bool plain_arrow = bytes[1] >= 'A' && bytes[1] <= 'D';
        if(plain_arrow) return std::string(reinterpret_cast<char*>(bytes), 2);

        if(bytes[1] != '1' || !read_exact(bytes + 2, 3)) return std::nullopt;
        const bool modifier = bytes[2] == ';' && bytes[3] >= '2' && bytes[3] <= '8';
        const bool modified_arrow = bytes[4] >= 'A' && bytes[4] <= 'D';
        if(!modifier || !modified_arrow) return std::nullopt;
        return std::string(reinterpret_cast<char*>(bytes), sizeof(bytes));
    }

    static std::size_t previous_word(std::string_view line, std::size_t cursor) {
        while(cursor > 0 && line[cursor - 1] == ' ') --cursor;
        while(cursor > 0 && line[cursor - 1] != ' ') --cursor;
        return cursor;
    }

    static std::size_t next_word(std::string_view line, std::size_t cursor) {
        while(cursor < line.size() && line[cursor] != ' ') ++cursor;
        while(cursor < line.size() && line[cursor] == ' ') ++cursor;
        return cursor;
    }

    bool read_exact(void* destination, std::size_t size) {
        auto* bytes = static_cast<unsigned char*>(destination);
        std::size_t received = 0;
        while (received < size) {
            pollfd descriptor{transport_.input_fd(), POLLIN, 0};
            const int ready = ::poll(&descriptor, 1, 1000);
            if (ready < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            if (ready == 0) {
                if (regular_ && regular_(context_) != 0) return false;
                continue;
            }
            const auto count = transport_.read_some(bytes + received, size - received);
            if (count <= 0) return false;
            received += static_cast<std::size_t>(count);
        }
        return true;
    }

    void consume_lf() const {
        pollfd descriptor{transport_.input_fd(), POLLIN, 0};
        if (::poll(&descriptor, 1, 0) <= 0) return;
        unsigned char next = 0; ::recv(transport_.input_fd(), &next, 1, MSG_PEEK);
        if (next == '\n') transport_.read_some(&next, 1);
    }
    bool redraw(const std::string& prompt, const std::string& line, std::size_t cursor) const {
        std::string output = "\r\033[2K" + prompt + line;
        if (cursor < line.size()) output += "\033[" + std::to_string(line.size() - cursor) + "D";
        return sx::cli::write_all(transport_, output);
    }
    void show_items(const std::vector<libcli2::CompletionItem>& items) const {
        const auto d = context_.decor();
        std::string output = "\r\n";
        if (items.empty()) output += "  " + d.warning("(no matches)") + "\r\n";
        for (const auto& item : items) {
            output += "  " + d.command(item.value);
            if (!item.description.empty()) output += "\t" + d.muted(item.description);
            output += "\r\n";
        }
        sx::cli::write_all(transport_, output);
    }
    void complete(std::string& line, std::size_t& cursor) {
        const auto result = cli_.complete(std::string_view(line).substr(0, cursor), context_);
        if (result.items.empty()) { show_help(line, cursor); return; }
        const std::string replacement = result.items.size() == 1 ? result.items.front().value : common_prefix(result.items);
        const std::size_t old_length = cursor - result.replace_begin;
        const bool changed = replacement.size() > old_length;
        if (changed || result.items.size() == 1) {
            line.replace(result.replace_begin, old_length, replacement);
            cursor = result.replace_begin + replacement.size();
            if (result.items.size() == 1 && (cursor == line.size() || line[cursor] != ' ')) line.insert(cursor++, 1, ' ');
        }
        if (result.items.size() > 1) show_items(result.items);
    }
    void show_help(const std::string& line, std::size_t cursor) {
        const auto completion = cli_.complete(std::string_view(line).substr(0, cursor), context_);
        if (!completion.items.empty()) { show_items(completion.items); return; }
        std::string path = line.substr(0, cursor);
        while (!path.empty() && path.back() == ' ') path.pop_back();
        auto output = cli_.help(path, context_);
        if (output.empty()) { show_items({}); return; }
        std::string wire = "\r\n";
        for (char ch : output) wire += ch == '\n' ? "\r\n" : std::string(1, ch);
        sx::cli::write_all(transport_, wire);
    }

    libcli2::FdTransport& transport_;
    libcli2::Cli& cli_;
    libcli2::Context& context_;
    std::function<int(libcli2::Context&)>& regular_;
    std::vector<std::string> history_;
};

} // namespace

int libcli2_socket_loop(libcli2::FdTransport& transport, Libcli2SocketOptions options) {
    libcli2::Cli cli;
    libcli2::Context context;
    context.mode = "0";
    // The socket loop begins only after Core has redeemed an admin ticket.
    // There is no unauthenticated or second-tier privilege state here.
    context.privilege = 15;
    context.io_handle = transport.output_fd();
    context.color_mode = libcli2::ColorMode::automatic;
    context.color_capable = true;
    context.write = [&transport](std::string_view text) {
        std::string wire;
        for (char ch : text) wire += ch == '\n' ? "\r\n" : std::string(1, ch);
        wire += "\r\n";
        sx::cli::write_all(transport, wire);
    };
    ConfigCli2Session config(
        std::move(options.config_access), std::move(options.config_documents));
    context.user_data = &config;
    config.register_commands(cli);
    cli.command("quit").help("Close this CLI session")
        .handler([](libcli2::Context&, const libcli2::Invocation&) { return 1; });
    cli.command("exit").help("Leave configuration mode or close this CLI session")
        .handler([&config](libcli2::Context& value, const libcli2::Invocation&) {
            if (!config.active()) return 1;
            config.reset(); value.mode = "0"; return 0;
        });
    cli.command("terminal color")
        .help("Set ANSI color output and optional color theme")
        .argument({"mode", "auto, on or off", true, false,
                   [](const libcli2::Context&, std::string_view prefix) {
                       std::vector<libcli2::CompletionItem> result;
                       for (const auto value : {"auto", "on", "off"})
                           if (std::string_view(value).substr(0, prefix.size()) == prefix) result.push_back({value, {}});
                       return result;
                   },
                   [](std::string_view value) { return value == "auto" || value == "on" || value == "off"; }})
        .argument({"style", "classic, solarized, monokai, nord, gruvbox, matrix, monochrome, amber or ice", false, false, {},
                   [](std::string_view value) {
                       libcli2::ColorTheme unused;
                       return libcli2::parse_color_theme(value, unused);
                   },
                   [](const libcli2::CompletionRequest& request) {
                       if (request.arguments.empty() || request.arguments.front() == "off")
                           return std::vector<libcli2::CompletionItem>{};
                       std::vector<libcli2::CompletionItem> result;
                       for (const auto name : libcli2::color_theme_names)
                           if (name.substr(0, request.prefix.size()) == request.prefix)
                               result.push_back({std::string(name), {}});
                       return result;
                   }})
        .handler([](libcli2::Context& value, const libcli2::Invocation& call) {
            const auto mode = call.arguments.front();
            if (mode == "off" && call.arguments.size() > 1) {
                value.print(value.decor().error("terminal color off does not accept a style"));
                return -1;
            }
            if (mode == "auto") value.color_mode = libcli2::ColorMode::automatic;
            else if (mode == "on") value.color_mode = libcli2::ColorMode::on;
            else value.color_mode = libcli2::ColorMode::off;
            if (call.arguments.size() > 1) libcli2::parse_color_theme(call.arguments[1], value.color_theme);
            const auto d = value.decor();
            std::string output = d.success("terminal colors: ") + d.value(mode);
            if (mode != "off") output += ", style: " + d.value(libcli2::color_theme_name(value.color_theme));
            value.print(output);
            return 0;
        });
    if (options.register_commands) options.register_commands(cli);
    SocketEditor editor(transport, cli, context, options.regular);
    context.confirm = [&editor](std::string_view prompt, const std::vector<std::string>& accepted_answers) {
        std::string answer;
        if (!editor.read_line(std::string(prompt), answer)) return false;
        return std::find(accepted_answers.begin(), accepted_answers.end(), answer) != accepted_answers.end();
    };
    config.set_secret_reader([&editor](std::string_view prompt, std::string& value) {
        // false disables terminal echo; the value is delivered directly to
        // the selected configuration adapter rather than the CLI parser.
        return editor.read_line(std::string(prompt), value, false);
    });
    if (!options.banner.empty()) sx::cli::write_all(transport, context.decor().heading(options.banner) + "\r\n");

    std::string line;
    while (editor.read_line(options.prompt ? options.prompt(context) : "smithproxy> ", line)) {
        if(options.session_valid && !options.session_valid()) {
            break;
        }
        const auto result = cli.execute(line, context);
        if (result.handler_status == 1) break;
        if (result.status != libcli2::ExecuteStatus::ok && result.status != libcli2::ExecuteStatus::empty) {
            sx::cli::write_all(transport, context.decor().error("% " + result.message) + "\r\n");
            if (!result.candidates.empty()) {
                const auto d = context.decor();
                std::string candidates = d.muted("  candidates:");
                for (const auto& candidate : result.candidates) candidates += " " + d.command(candidate);
                sx::cli::write_all(transport, candidates + "\r\n");
            }
        }
    }
    return 0;
}
