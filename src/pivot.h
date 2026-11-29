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

#ifndef __XILOADER_PIVOT_H_INCLUDED__
#define __XILOADER_PIVOT_H_INCLUDED__

#pragma once

#include <string>
#include <vector>

namespace xiloader
{
    /**
     * @brief DAT overlays through XIPivot's Core (https://github.com/HealsCodes/XIPivot).
     *
     * polcore and FFXiMain run inside this process, so hooking file opens here redirects
     * the client's DAT reads without Ashita or Windower.
     */
    class pivot
    {
    public:
        /**
         * @brief Adds the overlays and installs the file hooks. Call before polcore is loaded.
         *
         * @param rootPath  The folder holding the overlay folders.
         * @param overlays  Overlay folder names under rootPath, highest priority first.
         * @param debugLog  Logs every redirected file.
         *
         * @return True if the hooks are installed.
         */
        static bool enable(const std::string& rootPath, const std::vector<std::string>& overlays, bool debugLog);

        /**
         * @brief Removes the file hooks, if installed.
         */
        static void disable();

        /**
         * @brief The default overlay root: a DATs folder next to xiloader.exe.
         */
        static std::string defaultRootPath();
    };

} // namespace xiloader

#endif
