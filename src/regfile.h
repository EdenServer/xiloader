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

#ifndef __XILOADER_REGFILE_H_INCLUDED__
#define __XILOADER_REGFILE_H_INCLUDED__

#pragma once

#include <windows.h>

#include <optional>
#include <string>
#include <vector>

namespace xiloader
{
    struct RegistryValue
    {
        std::string       key;  // Relative to HKLM, e.g. "SOFTWARE\PlayOnlineUS\SquareEnix\FinalFantasyXI"
        std::string       name; // Empty for the key's default value (@)
        DWORD             type = REG_NONE;
        std::vector<BYTE> data; // REG_SZ includes its terminator
    };

    /**
     * @brief Reads regedit exports (.reg files) of HKEY_LOCAL_MACHINE.
     */
    class regfile
    {
    public:
        struct Contents
        {
            std::vector<RegistryValue> values;
            std::vector<std::string>   skippedLines; // "line 12: <text>", for lines that could not be read
        };

        /**
         * @brief Loads the values under rootKey from a .reg file (UTF-16 as regedit writes it, or REGEDIT4).
         *
         * Strings are converted to the ANSI code page, as RegQueryValueExA returns them.
         *
         * @param path      The .reg file.
         * @param rootKey   Only values under this HKLM key are loaded, e.g. "SOFTWARE\PlayOnlineUS".
         *
         * @return The values, or nothing if the file cannot be read.
         */
        static std::optional<Contents> load(const std::string& path, const std::string& rootKey);

        /**
         * @brief Removes doubled, leading and trailing backslashes, and the WOW6432Node a 32-bit key has in a
         *        64-bit regedit export ("SOFTWARE\WOW6432Node\PlayOnlineUS" -> "SOFTWARE\PlayOnlineUS").
         */
        static std::string normalizeKeyPath(const std::string& path);

        /**
         * @brief True if key is parent or one of its subkeys (case-insensitive).
         */
        static bool isKeyOrSubkey(const std::string& key, const std::string& parent);
    };

} // namespace xiloader

#endif
