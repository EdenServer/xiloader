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

#ifndef __XILOADER_REGISTRY_H_INCLUDED__
#define __XILOADER_REGISTRY_H_INCLUDED__

#pragma once

#include <string>

namespace xiloader
{
    /**
     * @brief Runs the client from a .reg file instead of the Windows registry (--registry).
     *
     * polcore and FFXiMain run inside this process, so hooking the registry and COM here is enough:
     *  - HKLM\SOFTWARE\PlayOnline{,US,EU} (the root of --lang) is answered from a sandbox in memory: the .reg file
     *    (a regedit export, UTF-16 or REGEDIT4) plus the client's own writes, which last for the session
     *    only. Nothing under that root falls back to the Windows registry: a value missing from the file is not
     *    found, and a registry function that is not hooked fails on a sandbox key's handle.
     *  - CoCreateInstance for the client's own classes (polcore, FFXiEntry, FxFileManager, GameMain) loads
     *    them from the DLLs under the .reg file's InstallFolder paths, so no COM registration is needed.
     */
    class registry
    {
    public:
        /**
         * @brief Loads the .reg file and installs the registry and COM hooks. Call before polcore is loaded.
         *
         * @param regFile   The .reg file describing the client install; a relative path is next to xiloader.exe.
         * @param lang      Loader language (0 JP, 1 US, 2 EU): picks SOFTWARE\PlayOnline{,US,EU}.
         *
         * @return True if the hooks are installed.
         */
        static bool enable(const std::string& regFile, int lang);

        /**
         * @brief Removes the hooks, if installed.
         */
        static void disable();
    };

} // namespace xiloader

#endif
