#include "MiniXml.h"
#include "global.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdlib>
#include <cstring>

namespace sftp::xml {

bool ReadFileAsBytes(const std::wstring& path, std::string& out)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER sz{};
    // Thousands of sessions take a few megabytes; a bigger file is not one
    // these programs wrote, and is refused rather than held in memory whole.
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (16 * 1024 * 1024)) {
        CloseHandle(h);
        return false;
    }
    out.resize(static_cast<size_t>(sz.QuadPart));
    DWORD read = 0;
    const BOOL ok = ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &read, nullptr);
    CloseHandle(h);
    if (!ok || read != out.size()) { out.clear(); return false; }
    return true;
}

// A UTF-16 BOM would mean the file was hand-edited in Notepad and is
// unusable, so only a UTF-8 BOM is stripped.
void StripUtf8Bom(std::string& s)
{
    if (s.size() >= 3 &&
        static_cast<unsigned char>(s[0]) == 0xEF &&
        static_cast<unsigned char>(s[1]) == 0xBB &&
        static_cast<unsigned char>(s[2]) == 0xBF) {
        s.erase(0, 3);
    }
}

std::string DecodeEntities(const std::string& in)
{
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ) {
        if (in[i] != '&') { out.push_back(in[i++]); continue; }
        const size_t semi = in.find(';', i + 1);
        if (semi == std::string::npos || semi - i > 8) {
            out.push_back(in[i++]);
            continue;
        }
        const std::string ent = in.substr(i + 1, semi - i - 1);
        if      (ent == "amp")  out.push_back('&');
        else if (ent == "lt")   out.push_back('<');
        else if (ent == "gt")   out.push_back('>');
        else if (ent == "quot") out.push_back('"');
        else if (ent == "apos") out.push_back('\'');
        else if (!ent.empty() && ent[0] == '#') {
            // Numeric char ref, written as UTF-8; code points above U+FFFF
            // and zero are dropped.
            const bool hex = ent.size() > 1 && (ent[1] == 'x' || ent[1] == 'X');
            unsigned cp = 0;
            const char* start = ent.c_str() + (hex ? 2 : 1);
            char* endp = nullptr;
            cp = static_cast<unsigned>(std::strtoul(start, &endp, hex ? 16 : 10));
            if (cp && cp < 0x80) {
                out.push_back(static_cast<char>(cp));
            } else if (cp < 0x800) {
                out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else if (cp < 0x10000) {
                out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            }
        } else {
            // Unknown entity — pass through literally.
            out.append(in, i, semi - i + 1);
        }
        i = semi + 1;
    }
    return out;
}

namespace {

class XmlReader {
public:
    explicit XmlReader(const std::string& text) noexcept
        : m_p(text.data()), m_end(text.data() + text.size()) {}

    // Parse until the first non-prolog top-level element and return it.
    bool ParseDocument(XmlNode& out)
    {
        SkipTrivia();
        if (!ReadElement(out)) return false;
        return true;
    }

private:
    const char* m_p;
    const char* m_end;
    // Nesting of the element being read. Real files nest a few levels
    // (session folders); the limit keeps a crafted file from exhausting the
    // stack of Total Commander's thread.
    int m_depth = 0;
    static constexpr int kMaxDepth = 64;

    bool Eof() const noexcept { return m_p >= m_end; }

    void SkipWhitespace()
    {
        while (!Eof()) {
            const unsigned char c = static_cast<unsigned char>(*m_p);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') ++m_p;
            else break;
        }
    }

    // Skip `<?xml ...?>`, `<!-- ... -->`, `<!DOCTYPE ...>` and whitespace.
    void SkipTrivia()
    {
        for (;;) {
            SkipWhitespace();
            if (Eof() || *m_p != '<') return;
            if (m_p + 1 >= m_end) return;
            const char c1 = m_p[1];
            if (c1 == '?') {
                const char* q = std::strstr(m_p, "?>");
                if (!q || q >= m_end) { m_p = m_end; return; }
                m_p = q + 2;
            } else if (c1 == '!') {
                if (m_p + 3 < m_end && m_p[2] == '-' && m_p[3] == '-') {
                    const char* e = std::strstr(m_p, "-->");
                    if (!e || e >= m_end) { m_p = m_end; return; }
                    m_p = e + 3;
                } else {
                    // <!DOCTYPE ...> or <![CDATA[...]]> — for our subset we
                    // only need to skip to the next matching '>'. Not fully
                    // correct for nested `[` … `]` but the files read here
                    // have neither DOCTYPE nor CDATA at the top level.
                    const char* e = static_cast<const char*>(
                        std::memchr(m_p, '>', m_end - m_p));
                    if (!e) { m_p = m_end; return; }
                    m_p = e + 1;
                }
            } else {
                return;
            }
        }
    }

    static bool IsNameStart(unsigned char c) noexcept
    {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
               c == '_' || c == ':' || c >= 0x80;
    }
    static bool IsNameChar(unsigned char c) noexcept
    {
        return IsNameStart(c) || (c >= '0' && c <= '9') ||
               c == '-' || c == '.';
    }

    bool ReadName(std::string& out)
    {
        if (Eof() || !IsNameStart(static_cast<unsigned char>(*m_p))) return false;
        const char* start = m_p;
        while (!Eof() && IsNameChar(static_cast<unsigned char>(*m_p))) ++m_p;
        out.assign(start, m_p - start);
        return true;
    }

    bool ReadQuotedAttr(std::string& out)
    {
        if (Eof()) return false;
        const char q = *m_p;
        if (q != '"' && q != '\'') return false;
        ++m_p;
        const char* start = m_p;
        while (!Eof() && *m_p != q) ++m_p;
        if (Eof()) return false;
        out.assign(start, m_p - start);
        out = DecodeEntities(out);
        ++m_p;
        return true;
    }

    // Called with m_p pointing at the opening '<' of an element.
    bool ReadElement(XmlNode& node)
    {
        if (Eof() || *m_p != '<') return false;
        ++m_p;
        if (!ReadName(node.name)) return false;

        // Attributes.
        for (;;) {
            SkipWhitespace();
            if (Eof()) return false;
            if (*m_p == '>' || *m_p == '/') break;
            std::string aname, aval;
            if (!ReadName(aname)) return false;
            SkipWhitespace();
            if (Eof() || *m_p != '=') return false;
            ++m_p;
            SkipWhitespace();
            if (!ReadQuotedAttr(aval)) return false;
            node.attrs.emplace_back(std::move(aname), std::move(aval));
        }

        if (*m_p == '/') {
            // Self-closing element: <Foo/>.
            ++m_p;
            if (Eof() || *m_p != '>') return false;
            ++m_p;
            return true;
        }
        // Regular element: consume '>' then parse content.
        ++m_p;

        std::string textBuf;
        for (;;) {
            if (Eof()) return false;
            if (*m_p != '<') {
                textBuf.push_back(*m_p++);
                continue;
            }
            // '<' — could be child, comment, end tag.
            if (m_p + 1 < m_end && m_p[1] == '!') {
                // Comment or CDATA — skip cheaply.
                if (m_p + 3 < m_end && m_p[2] == '-' && m_p[3] == '-') {
                    const char* e = std::strstr(m_p, "-->");
                    if (!e || e >= m_end) return false;
                    m_p = e + 3;
                } else if (m_p + 8 < m_end && std::strncmp(m_p, "<![CDATA[", 9) == 0) {
                    const char* e = std::strstr(m_p, "]]>");
                    if (!e || e >= m_end) return false;
                    textBuf.append(m_p + 9, e - (m_p + 9));
                    m_p = e + 3;
                } else {
                    const char* e = static_cast<const char*>(
                        std::memchr(m_p, '>', m_end - m_p));
                    if (!e) return false;
                    m_p = e + 1;
                }
                continue;
            }
            if (m_p + 1 < m_end && m_p[1] == '/') {
                // End tag: </Name>
                m_p += 2;
                std::string endName;
                if (!ReadName(endName)) return false;
                SkipWhitespace();
                if (Eof() || *m_p != '>') return false;
                ++m_p;
                if (endName != node.name) {
                    SFTP_LOG("XML", "  end-tag mismatch open='%s' close='%s'",
                             node.name.c_str(), endName.c_str());
                    return false;
                }
                node.text = DecodeEntities(textBuf);
                return true;
            }
            // Child element.
            if (m_depth >= kMaxDepth) {
                SFTP_LOG("XML", "  nesting deeper than %d levels, file skipped", kMaxDepth);
                return false;
            }
            XmlNode child;
            ++m_depth;
            const bool childOk = ReadElement(child);
            --m_depth;
            if (!childOk) return false;
            node.children.push_back(std::move(child));
        }
    }
};

}  // namespace

bool ParseDocument(const std::string& text, XmlNode& out)
{
    XmlReader reader(text);
    return reader.ParseDocument(out);
}

std::string TrimAscii(const std::string& s)
{
    size_t a = 0, b = s.size();
    while (a < b && (unsigned char)s[a] <= 0x20) ++a;
    while (b > a && (unsigned char)s[b - 1] <= 0x20) --b;
    return s.substr(a, b - a);
}

const XmlNode* FindChild(const XmlNode& parent, const char* name) noexcept
{
    for (const auto& c : parent.children)
        if (_stricmp(c.name.c_str(), name) == 0) return &c;
    return nullptr;
}

std::string ChildText(const XmlNode& parent, const char* name)
{
    const XmlNode* c = FindChild(parent, name);
    return c ? TrimAscii(c->text) : std::string();
}

std::string Attr(const XmlNode& node, const char* name)
{
    for (const auto& [key, value] : node.attrs)
        if (_stricmp(key.c_str(), name) == 0) return value;
    return {};
}

}  // namespace sftp::xml
