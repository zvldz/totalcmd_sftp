#pragma once

#include <string>
#include <utility>
#include <vector>

namespace sftp::xml {

// Minimal XML reader for the session files other programs write
// (FileZilla's sitemanager.xml, SuperPuTTY's Sessions.XML): machine-written
// files with a tiny subset of XML — elements, text nodes and attributes. No
// DTDs, no namespaces, no processing instructions beyond the leading
// `<?xml ... ?>` prolog; CDATA is taken as text. A small hand-written parser
// is enough and keeps the plugin free of MSXML COM.

struct XmlNode {
    std::string                                        name;
    std::vector<std::pair<std::string, std::string>>   attrs;
    std::string                                        text;   // concatenated direct text nodes
    std::vector<XmlNode>                               children;
};

// The whole file, refused when it is empty or bigger than 16 MB: no
// session file is that big, and it is not held in memory whole.
bool ReadFileAsBytes(const std::wstring& path, std::string& out);

// Both programs write UTF-8, with or without BOM; the BOM is dropped.
void StripUtf8Bom(std::string& s);

// `&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;` and numeric references (as
// UTF-8, up to U+FFFF); anything else is kept as written.
std::string DecodeEntities(const std::string& in);

// Parses the first top-level element after the prolog, comments and
// DOCTYPE into `out`. False on malformed input, or nesting deeper than 64
// levels.
bool ParseDocument(const std::string& text, XmlNode& out);

// ASCII whitespace trimmed on both ends.
std::string TrimAscii(const std::string& s);

// The first direct child named `name` (case-insensitive), or nullptr.
const XmlNode* FindChild(const XmlNode& parent, const char* name) noexcept;

// The trimmed text of that child, empty when there is none.
std::string ChildText(const XmlNode& parent, const char* name);

// The value of attribute `name` (case-insensitive), empty when missing.
std::string Attr(const XmlNode& node, const char* name);

}  // namespace sftp::xml
