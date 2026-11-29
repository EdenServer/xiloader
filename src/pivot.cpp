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

#include "pivot.h"
#include "console.h"

#include <Redirector.h>

#include <cstdarg>
#include <filesystem>

namespace xiloader
{
    namespace
    {
        /* Prints XIPivot's log messages to the console. */
        class ConsoleDelegate : public XiPivot::Core::IDelegate
        {
        public:
            void logMessage(LogLevel level, std::string message) override
            {
                if (level == LogLevel::Discard)
                {
                    return;
                }
                console::output(colorFor(level), "[pivot] %s", message.c_str());
            }

            void logMessageF(LogLevel level, std::string fmt, ...) override
            {
                if (level == LogLevel::Discard)
                {
                    return;
                }

                char    buffer[1024];
                va_list args;
                va_start(args, fmt);
                ::vsnprintf(buffer, sizeof buffer, fmt.c_str(), args);
                va_end(args);

                logMessage(level, buffer);
            }

        private:
            static color colorFor(LogLevel level)
            {
                switch (level)
                {
                    case LogLevel::Error:
                        return color::error;
                    case LogLevel::Warn:
                        return color::warning;
                    default:
                        return color::info;
                }
            }
        };

        ConsoleDelegate g_ConsoleDelegate;
    } // namespace

    bool pivot::enable(const std::string& rootPath, const std::vector<std::string>& overlays, bool debugLog)
    {
        auto& redirector = XiPivot::Core::Redirector::instance();
        redirector.setLogProvider(&g_ConsoleDelegate);
        redirector.setDebugLog(debugLog);

        if (!std::filesystem::is_directory(rootPath))
        {
            console::output(color::error, "DAT overlay folder not found: %s", rootPath.c_str());
            return false;
        }

        /* Root first: addOverlay resolves each name against the current root. */
        redirector.setRootPath(rootPath);

        size_t added = 0;
        for (const auto& overlay : overlays)
        {
            if (redirector.addOverlay(overlay))
            {
                ++added;
            }
            else
            {
                console::output(color::warning, "DAT overlay not found or empty: %s\\%s", rootPath.c_str(), overlay.c_str());
            }
        }

        if (added == 0)
        {
            console::output(color::warning, "No DAT overlays loaded; using the game's own DATs.");
            return false;
        }

        if (!redirector.setupHooks())
        {
            console::output(color::error, "Failed to hook file access for DAT overlays.");
            return false;
        }

        console::output(color::success, "Loaded %u DAT overlay(s) from %s", static_cast<unsigned>(added), rootPath.c_str());
        return true;
    }

    void pivot::disable()
    {
        auto& redirector = XiPivot::Core::Redirector::instance();
        if (redirector.hooksActive())
        {
            redirector.releaseHooks();
        }
    }

    std::string pivot::defaultRootPath()
    {
        char path[MAX_PATH] = {};
        ::GetModuleFileNameA(nullptr, path, MAX_PATH);

        return (std::filesystem::path(path).parent_path() / "DATs").string();
    }

} // namespace xiloader
