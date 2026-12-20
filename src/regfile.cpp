/*
===========================================================================

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see http://www.gnu.org/licenses/

===========================================================================
*/

#include "regfile.h"

#include <cctype>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>

namespace xiloader
{
    namespace
    {
        struct Line
        {
            int         number;
            std::string text;
        };

        bool startsWith(const std::string& text, const char* prefix)
        {
            return text.compare(0, strlen(prefix), prefix) == 0;
        }

        bool startsWithNoCase(const char* text, const char* prefix)
        {
            return _strnicmp(text, prefix, strlen(prefix)) == 0;
        }

        bool endsWith(const std::string& text, char c)
        {
            return !text.empty() && text.back() == c;
        }

        std::string toAnsi(const wchar_t* text, size_t length)
        {
            if (length == 0)
            {
                return {};
            }

            int         size = WideCharToMultiByte(CP_ACP, 0, text, (int)length, nullptr, 0, nullptr, nullptr);
            std::string result(size, '\0');
            WideCharToMultiByte(CP_ACP, 0, text, (int)length, result.data(), size, nullptr, nullptr);
            return result;
        }

        bool readText(const std::string& path, std::string& text, bool& isUtf16)
        {
            std::ifstream file(path, std::ios::binary);
            if (!file)
            {
                return false;
            }

            std::string raw((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());

            isUtf16 = raw.size() >= 2 && (unsigned char)raw[0] == 0xFF && (unsigned char)raw[1] == 0xFE;
            text    = isUtf16 ? toAnsi((const wchar_t*)(raw.data() + 2), (raw.size() - 2) / 2) : raw;
            return true;
        }

        /**
         * Splits the text into lines, joining a value continued over several lines
         * ("hex:aa,bb,\" followed by indented lines) into one.
         */
        std::vector<Line> readLines(const std::string& text)
        {
            std::vector<Line> lines;
            std::string       continued;
            int               number = 0;
            size_t            pos    = 0;

            while (pos < text.size())
            {
                size_t end = text.find('\n', pos);
                if (end == std::string::npos)
                {
                    end = text.size();
                }

                std::string line = text.substr(pos, end - pos);
                pos              = end + 1;
                number++;

                while (endsWith(line, '\r'))
                {
                    line.pop_back();
                }

                bool isContinuation = !continued.empty();
                if (isContinuation)
                {
                    line.erase(0, line.find_first_not_of(" \t"));
                }

                bool continues = isContinuation ? endsWith(line, '\\')
                                                : endsWith(line, '\\') && line.find('=') != std::string::npos && line[0] != '[';
                if (continues)
                {
                    line.pop_back();
                    continued += line;
                    continue;
                }

                lines.push_back({ number, continued + line });
                continued.clear();
            }

            return lines;
        }

        /* "[HKEY_LOCAL_MACHINE\SOFTWARE\PlayOnlineUS]" -> "SOFTWARE\PlayOnlineUS"; nothing for other hives. */
        std::optional<std::string> parseKeyLine(const std::string& line)
        {
            const char prefix[] = "[HKEY_LOCAL_MACHINE\\";
            const size_t begin  = sizeof prefix - 1;

            size_t end = line.rfind(']');
            if (end == std::string::npos || end < begin || !startsWithNoCase(line.c_str(), prefix))
            {
                return std::nullopt;
            }

            return regfile::normalizeKeyPath(line.substr(begin, end - begin));
        }

        /* Reads a quoted string at cursor, unescaping \\ and \", and moves cursor past it. */
        bool readQuoted(const char*& cursor, std::string& text)
        {
            const char* c = cursor + 1;
            text.clear();

            while (*c && *c != '"')
            {
                if (c[0] == '\\' && (c[1] == '\\' || c[1] == '"'))
                {
                    c++;
                }
                text += *c++;
            }

            if (*c != '"')
            {
                return false;
            }

            cursor = c + 1;
            return true;
        }

        /* "aa,bb,cc" */
        bool parseHexBytes(const char* text, std::vector<BYTE>& bytes)
        {
            bytes.clear();

            while (*text)
            {
                while (*text == ',' || isspace((unsigned char)*text))
                {
                    text++;
                }
                if (!*text)
                {
                    break;
                }
                if (!isxdigit((unsigned char)text[0]) || !isxdigit((unsigned char)text[1]))
                {
                    return false;
                }

                const char pair[3] = { text[0], text[1], '\0' };
                bytes.push_back((BYTE)strtoul(pair, nullptr, 16));
                text += 2;
            }

            return true;
        }

        bool parseTypedData(const char* text, DWORD& type, std::vector<BYTE>& data)
        {
            if (startsWithNoCase(text, "dword:"))
            {
                const char* digits = text + 6;
                char*       end    = nullptr;
                DWORD       value  = (DWORD)strtoul(digits, &end, 16);
                if (end == digits || *end || strlen(digits) > 8)
                {
                    return false;
                }

                type = REG_DWORD;
                data.assign((BYTE*)&value, (BYTE*)&value + sizeof value);
                return true;
            }

            if (startsWithNoCase(text, "hex:"))
            {
                type = REG_BINARY;
                return parseHexBytes(text + 4, data);
            }

            if (startsWithNoCase(text, "hex("))
            {
                char* end = nullptr;
                type      = (DWORD)strtoul(text + 4, &end, 16);
                if (end[0] != ')' || end[1] != ':')
                {
                    return false;
                }
                return parseHexBytes(end + 2, data);
            }

            return false;
        }

        /* "name"=<data> or @=<data>. A UTF-16 file's REG_EXPAND_SZ / REG_MULTI_SZ hex data is UTF-16 too. */
        bool parseValueLine(const std::string& line, bool isUtf16, RegistryValue& value)
        {
            const char* cursor = line.c_str();

            if (*cursor == '@')
            {
                cursor++;
            }
            else if (*cursor != '"' || !readQuoted(cursor, value.name))
            {
                return false;
            }

            if (*cursor != '=')
            {
                return false;
            }
            cursor++;

            if (*cursor == '-') // deletion entry, nothing to load
            {
                return false;
            }

            if (*cursor == '"')
            {
                std::string text;
                if (!readQuoted(cursor, text))
                {
                    return false;
                }

                value.type = REG_SZ;
                value.data.assign(text.begin(), text.end());
                value.data.push_back('\0');
                return true;
            }

            if (!parseTypedData(cursor, value.type, value.data))
            {
                return false;
            }

            if (isUtf16 && (value.type == REG_EXPAND_SZ || value.type == REG_MULTI_SZ))
            {
                std::string text = toAnsi((const wchar_t*)value.data.data(), value.data.size() / 2);
                value.data.assign(text.begin(), text.end());
            }
            return true;
        }
    } // namespace

    std::optional<regfile::Contents> regfile::load(const std::string& path, const std::string& rootKey)
    {
        std::string text;
        bool        isUtf16 = false;
        if (!readText(path, text, isUtf16))
        {
            return std::nullopt;
        }

        Contents    contents;
        std::string currentKey;
        bool        inRootKey = false;

        for (const auto& line : readLines(text))
        {
            const std::string& s = line.text;

            if (s.empty() || s[0] == ';' || startsWith(s, "REGEDIT4") || startsWith(s, "Windows Registry Editor"))
            {
                continue;
            }

            if (s[0] == '[')
            {
                auto key   = parseKeyLine(s);
                inRootKey  = key && isKeyOrSubkey(*key, rootKey);
                currentKey = key.value_or("");
                continue;
            }

            if (!inRootKey)
            {
                continue;
            }

            RegistryValue value;
            if (parseValueLine(s, isUtf16, value))
            {
                value.key = currentKey;
                contents.values.push_back(std::move(value));
            }
            else
            {
                contents.skippedLines.push_back("line " + std::to_string(line.number) + ": " + s.substr(0, 80));
            }
        }

        return contents;
    }

    std::string regfile::normalizeKeyPath(const std::string& path)
    {
        std::string result;
        for (char c : path)
        {
            if (c == '\\' && (result.empty() || result.back() == '\\'))
            {
                continue;
            }
            result += c;
        }

        while (endsWith(result, '\\'))
        {
            result.pop_back();
        }

        const std::string wow64Key = "SOFTWARE\\WOW6432Node";
        if (isKeyOrSubkey(result, wow64Key))
        {
            result.erase(strlen("SOFTWARE"), strlen("\\WOW6432Node"));
        }

        return result;
    }

    bool regfile::isKeyOrSubkey(const std::string& key, const std::string& parent)
    {
        return _strnicmp(key.c_str(), parent.c_str(), parent.size()) == 0 &&
               (key.size() == parent.size() || key[parent.size()] == '\\');
    }

} // namespace xiloader
