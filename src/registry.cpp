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

#include "defines.h"

#include "console.h"
#include "functions.h"
#include "regfile.h"
#include "registry.h"

#include <objbase.h>

#include <algorithm>
#include <filesystem>

namespace xiloader
{
    namespace
    {
        bool g_Active = false;

        std::string exeDirectory()
        {
            char path[MAX_PATH] = {};
            ::GetModuleFileNameA(nullptr, path, MAX_PATH);

            return std::filesystem::path(path).parent_path().string() + "\\";
        }

        /* A REG_SZ's text without its terminator (and safe if it has none). */
        std::string stringData(const RegistryValue& value)
        {
            std::string text(value.data.begin(), value.data.end());
            return text.substr(0, text.find('\0'));
        }

        /*
         * The registry sandbox: values from the .reg file, and the client's writes, kept for this session only.
         * Everything here is guarded by g_StoreLock; polcore and FFXi call the registry from several threads.
         */

        class ValueList
        {
        public:
            const RegistryValue* find(const std::string& key, const std::string& name) const
            {
                size_t index = indexOf(key, name);
                return index == NotFound ? nullptr : &m_Values[index];
            }

            void set(RegistryValue value)
            {
                size_t index = indexOf(value.key, value.name);
                if (index == NotFound)
                {
                    m_Values.push_back(std::move(value));
                }
                else
                {
                    m_Values[index] = std::move(value);
                }
            }

            const std::vector<RegistryValue>& all() const
            {
                return m_Values;
            }

        private:
            static constexpr size_t NotFound = SIZE_MAX;

            size_t indexOf(const std::string& key, const std::string& name) const
            {
                for (size_t i = 0; i < m_Values.size(); i++)
                {
                    if (_stricmp(m_Values[i].key.c_str(), key.c_str()) == 0 && _stricmp(m_Values[i].name.c_str(), name.c_str()) == 0)
                    {
                        return i;
                    }
                }
                return NotFound;
            }

            std::vector<RegistryValue> m_Values;
        };

        /* A handle the client holds for a key in the sandbox. */
        struct SandboxKey
        {
            HKEY        handle;
            std::string path;
        };

        CRITICAL_SECTION         g_StoreLock;
        std::string              g_RootKey; // "SOFTWARE\PlayOnlineUS"
        ValueList                g_SessionWrites;
        ValueList                g_RegFileValues;
        std::vector<std::string> g_CreatedKeys; // keys made by RegCreateKeyEx that hold no values
        std::vector<SandboxKey> g_SandboxKeys;

        class StoreLock
        {
        public:
            StoreLock()
            {
                EnterCriticalSection(&g_StoreLock);
            }

            ~StoreLock()
            {
                LeaveCriticalSection(&g_StoreLock);
            }
        };

        /* The client's own writes win over the .reg file. */
        const RegistryValue* findValue(const std::string& key, const std::string& name)
        {
            for (const ValueList* list : { &g_SessionWrites, &g_RegFileValues })
            {
                if (const RegistryValue* value = list->find(key, name))
                {
                    return value;
                }
            }
            return nullptr;
        }

        bool keyExists(const std::string& key)
        {
            if (_stricmp(key.c_str(), g_RootKey.c_str()) == 0)
            {
                return true;
            }

            auto holdsKey = [&](const RegistryValue& value)
            {
                return regfile::isKeyOrSubkey(value.key, key);
            };

            for (const ValueList* list : { &g_SessionWrites, &g_RegFileValues })
            {
                if (std::any_of(list->all().begin(), list->all().end(), holdsKey))
                {
                    return true;
                }
            }

            return std::any_of(g_CreatedKeys.begin(), g_CreatedKeys.end(), [&](const std::string& created)
            {
                return regfile::isKeyOrSubkey(created, key);
            });
        }

        const std::string* sandboxKeyPath(HKEY handle)
        {
            for (const auto& key : g_SandboxKeys)
            {
                if (key.handle == handle)
                {
                    return &key.path;
                }
            }
            return nullptr;
        }

        LSTATUS(WINAPI* Real_RegOpenKeyExA)(HKEY, LPCSTR, DWORD, REGSAM, PHKEY) = RegOpenKeyExA;
        LSTATUS(WINAPI* Real_RegOpenKeyA)(HKEY, LPCSTR, PHKEY) = RegOpenKeyA;
        LSTATUS(WINAPI* Real_RegCreateKeyExA)(HKEY, LPCSTR, DWORD, LPSTR, DWORD, REGSAM, const LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD) = RegCreateKeyExA;
        LSTATUS(WINAPI* Real_RegQueryValueExA)(HKEY, LPCSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD) = RegQueryValueExA;
        LSTATUS(WINAPI* Real_RegSetValueExA)(HKEY, LPCSTR, DWORD, DWORD, const BYTE*, DWORD) = RegSetValueExA;
        LSTATUS(WINAPI* Real_RegDeleteKeyA)(HKEY, LPCSTR) = RegDeleteKeyA;
        LSTATUS(WINAPI* Real_RegCloseKey)(HKEY) = RegCloseKey;

        /*
         * The client gets an event handle for a sandbox key: unique while open, closed by RegCloseKey like any
         * handle, and any registry function that is not hooked fails on it with ERROR_INVALID_HANDLE instead of
         * reaching the Windows registry.
         */
        LSTATUS openSandboxKey(const std::string& path, PHKEY result)
        {
            HANDLE handle = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!handle)
            {
                return (LSTATUS)::GetLastError();
            }

            g_SandboxKeys.push_back({ (HKEY)handle, path });
            *result = (HKEY)handle;
            return ERROR_SUCCESS;
        }

        LSTATUS openExistingKey(const std::string& path, PHKEY result)
        {
            return keyExists(path) ? openSandboxKey(path, result) : ERROR_FILE_NOT_FOUND;
        }

        void forgetSandboxKey(HKEY handle)
        {
            auto it = std::find_if(g_SandboxKeys.begin(), g_SandboxKeys.end(), [&](const SandboxKey& key)
            {
                return key.handle == handle;
            });
            if (it != g_SandboxKeys.end())
            {
                g_SandboxKeys.erase(it);
            }
        }

        /* Looked up in enable(): finding it inside a hook, under g_StoreLock, could deadlock with a DLL being loaded. */
        typedef LONG(NTAPI* NtQueryKey_t)(HANDLE, int, PVOID, ULONG, PULONG);
        NtQueryKey_t NtQueryKey = nullptr;

        /* HKLM-relative path of a Windows registry key handle, through NtQueryKey(KeyNameInformation). */
        bool windowsKeyPath(HKEY handle, std::string& path)
        {
            const int KeyNameInformation = 3;
            const int MaxKeyLength       = 512;

            if (!NtQueryKey)
            {
                return false;
            }

            union
            {
                ULONG length;
                BYTE  raw[sizeof(ULONG) + MaxKeyLength * sizeof(WCHAR)];
            } info;

            ULONG returned = 0;
            if (NtQueryKey(handle, KeyNameInformation, &info, sizeof info, &returned) != 0)
            {
                return false;
            }

            char name[MaxKeyLength];
            int  length = WideCharToMultiByte(CP_ACP, 0, (const WCHAR*)(info.raw + sizeof(ULONG)), (int)(info.length / sizeof(WCHAR)),
                                              name, sizeof name - 1, nullptr, nullptr);
            if (length <= 0)
            {
                return false;
            }
            name[length] = '\0';

            const std::string machine = "\\REGISTRY\\MACHINE";
            if (!regfile::isKeyOrSubkey(name, machine))
            {
                return false;
            }

            path = name + machine.size();
            return true;
        }

        /* The normalized path of parent\subKey, if it lies inside the sandbox. */
        bool pathInSandbox(HKEY parent, LPCSTR subKey, std::string& path)
        {
            std::string parentPath;

            if (const std::string* sandboxParent = sandboxKeyPath(parent))
            {
                parentPath = *sandboxParent;
            }
            else if (parent != HKEY_LOCAL_MACHINE)
            {
                bool isPredefined = (ULONG_PTR)parent >= 0x80000000u && (ULONG_PTR)parent <= 0x800000FFu;
                if (isPredefined) // HKCU, HKCR, ...
                {
                    return false;
                }

                // A Windows registry handle can only lead into the sandbox if the subkey names it (HKLM\SOFTWARE + PlayOnlineUS).
                std::string upperSubKey = subKey ? subKey : "";
                std::transform(upperSubKey.begin(), upperSubKey.end(), upperSubKey.begin(), ::toupper);
                bool namesRoot = upperSubKey.find("PLAYONLINE") != std::string::npos;
                if (!namesRoot || !windowsKeyPath(parent, parentPath))
                {
                    return false;
                }
            }

            path = regfile::normalizeKeyPath(parentPath + "\\" + (subKey ? subKey : ""));
            return regfile::isKeyOrSubkey(path, g_RootKey);
        }

        /* RegQueryValueEx's buffer rules: size alone asks for the size, a short buffer gets ERROR_MORE_DATA (and the type). */
        LSTATUS copyData(const RegistryValue& value, LPDWORD type, LPBYTE data, LPDWORD size)
        {
            const DWORD needed = (DWORD)value.data.size();
            if (data && !size)
            {
                return ERROR_INVALID_PARAMETER;
            }
            if (type)
            {
                *type = value.type;
            }
            if (data && *size < needed)
            {
                *size = needed;
                return ERROR_MORE_DATA;
            }

            if (data && needed)
            {
                memcpy(data, value.data.data(), needed);
            }
            if (size)
            {
                *size = needed;
            }
            return ERROR_SUCCESS;
        }

        LSTATUS storeWrite(const std::string& key, const std::string& name, DWORD type, const BYTE* data, DWORD size)
        {
            if (!data && size)
            {
                return ERROR_INVALID_PARAMETER;
            }

            RegistryValue value{ key, name, type, std::vector<BYTE>(data, data + size) };

            // Stored with a terminator so reads return it like the Windows registry
            bool isString = type == REG_SZ || type == REG_EXPAND_SZ;
            if (isString && (value.data.empty() || value.data.back() != '\0'))
            {
                value.data.push_back('\0');
            }

            g_SessionWrites.set(std::move(value));
            return ERROR_SUCCESS;
        }

        LSTATUS WINAPI Mine_RegOpenKeyExA(HKEY parent, LPCSTR subKey, DWORD options, REGSAM access, PHKEY result)
        {
            {
                StoreLock   lock;
                std::string path;
                if (result && pathInSandbox(parent, subKey, path))
                {
                    return openExistingKey(path, result);
                }
            }

            return Real_RegOpenKeyExA(parent, subKey, options, access, result);
        }

        LSTATUS WINAPI Mine_RegOpenKeyA(HKEY parent, LPCSTR subKey, PHKEY result)
        {
            {
                StoreLock   lock;
                std::string path;
                if (result && pathInSandbox(parent, subKey, path))
                {
                    // RegOpenKey hands back the parent itself for an empty subkey
                    if ((!subKey || !*subKey) && sandboxKeyPath(parent))
                    {
                        *result = parent;
                        return ERROR_SUCCESS;
                    }
                    return openExistingKey(path, result);
                }
            }

            return Real_RegOpenKeyA(parent, subKey, result);
        }

        LSTATUS WINAPI Mine_RegCreateKeyExA(HKEY parent, LPCSTR subKey, DWORD reserved, LPSTR className, DWORD options, REGSAM access,
                                            const LPSECURITY_ATTRIBUTES security, PHKEY result, LPDWORD disposition)
        {
            {
                StoreLock   lock;
                std::string path;
                if (result && pathInSandbox(parent, subKey, path))
                {
                    bool existed = keyExists(path);
                    if (!existed)
                    {
                        g_CreatedKeys.push_back(path);
                    }
                    if (disposition)
                    {
                        *disposition = existed ? REG_OPENED_EXISTING_KEY : REG_CREATED_NEW_KEY;
                    }
                    return openSandboxKey(path, result);
                }
            }

            return Real_RegCreateKeyExA(parent, subKey, reserved, className, options, access, security, result, disposition);
        }

        LSTATUS WINAPI Mine_RegQueryValueExA(HKEY key, LPCSTR name, LPDWORD reserved, LPDWORD type, LPBYTE data, LPDWORD size)
        {
            {
                StoreLock lock;
                if (const std::string* path = sandboxKeyPath(key))
                {
                    const RegistryValue* value = findValue(*path, name ? name : "");
                    return value ? copyData(*value, type, data, size) : ERROR_FILE_NOT_FOUND;
                }
            }

            return Real_RegQueryValueExA(key, name, reserved, type, data, size);
        }

        LSTATUS WINAPI Mine_RegSetValueExA(HKEY key, LPCSTR name, DWORD reserved, DWORD type, const BYTE* data, DWORD size)
        {
            {
                StoreLock lock;
                if (const std::string* path = sandboxKeyPath(key))
                {
                    return storeWrite(*path, name ? name : "", type, data, size);
                }
            }

            return Real_RegSetValueExA(key, name, reserved, type, data, size);
        }

        LSTATUS WINAPI Mine_RegDeleteKeyA(HKEY parent, LPCSTR subKey)
        {
            {
                StoreLock   lock;
                std::string path;
                if (pathInSandbox(parent, subKey, path))
                {
                    // No client code deletes keys; refusing keeps the Windows registry safe without sandboxing deletes.
                    return ERROR_ACCESS_DENIED;
                }
            }

            return Real_RegDeleteKeyA(parent, subKey);
        }

        LSTATUS WINAPI Mine_RegCloseKey(HKEY key)
        {
            {
                StoreLock lock;
                forgetSandboxKey(key);
            }

            return Real_RegCloseKey(key);
        }

        /*
         * COM: the client's classes are created from the DLLs under InstallFolder, so no COM registration is needed.
         * FFXi.dll creates FxFileManager and GameMain itself on every FFXiEntry creation, so the loader's own two
         * CoCreateInstance calls are not the only ones to answer.
         */

        struct ComClass
        {
            const char* name;
            CLSID       clsid;
            std::string dllPath;
        };

        std::vector<ComClass> g_ComClasses;

        HRESULT(WINAPI* Real_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*) = nullptr;

        HRESULT createFromDll(const ComClass& comClass, LPUNKNOWN outer, REFIID riid, LPVOID* result)
        {
            // Like COM's InprocServer32 load: the DLL's own folder is searched for its dependencies
            HMODULE module = ::LoadLibraryExA(comClass.dllPath.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
            if (!module)
            {
                console::output(color::error, "--registry: cannot load %s for %s (error %lu)", comClass.dllPath.c_str(), comClass.name, ::GetLastError());
                return REGDB_E_CLASSNOTREG;
            }

            typedef HRESULT(WINAPI * DllGetClassObject_t)(REFCLSID, REFIID, LPVOID*);
            auto DllGetClassObject = (DllGetClassObject_t)(void*)::GetProcAddress(module, "DllGetClassObject");
            if (!DllGetClassObject)
            {
                console::output(color::error, "--registry: %s has no DllGetClassObject", comClass.dllPath.c_str());
                return REGDB_E_CLASSNOTREG;
            }

            IClassFactory* factory = nullptr;
            HRESULT        hr      = DllGetClassObject(comClass.clsid, IID_IClassFactory, (LPVOID*)&factory);
            if (FAILED(hr) || !factory)
            {
                console::output(color::error, "--registry: %s has no %s class (0x%08lX)", comClass.dllPath.c_str(), comClass.name, (unsigned long)hr);
                return FAILED(hr) ? hr : E_FAIL;
            }

            hr = factory->CreateInstance(outer, riid, result);
            factory->Release();
            return hr;
        }

        HRESULT WINAPI Mine_CoCreateInstance(REFCLSID clsid, LPUNKNOWN outer, DWORD context, REFIID riid, LPVOID* result)
        {
            for (const auto& comClass : g_ComClasses)
            {
                if (IsEqualCLSID(clsid, comClass.clsid))
                {
                    return createFromDll(comClass, outer, riid, result);
                }
            }

            return Real_CoCreateInstance(clsid, outer, context, riid, result);
        }

        /*
         * Reads an export straight from the module's export table. GetProcAddress may be answered by a compat shim
         * (apphelp) with a stub that the client's DLLs, resolved without the shim, never call.
         */
        void* findExport(HMODULE module, const char* name)
        {
            auto base      = (const BYTE*)module;
            auto dosHeader = (const IMAGE_DOS_HEADER*)base;
            auto ntHeaders = (const IMAGE_NT_HEADERS32*)(base + dosHeader->e_lfanew);
            auto directory = &ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            if (!directory->VirtualAddress)
            {
                return nullptr;
            }

            auto exports   = (const IMAGE_EXPORT_DIRECTORY*)(base + directory->VirtualAddress);
            auto names     = (const DWORD*)(base + exports->AddressOfNames);
            auto ordinals  = (const WORD*)(base + exports->AddressOfNameOrdinals);
            auto functions = (const DWORD*)(base + exports->AddressOfFunctions);

            for (DWORD i = 0; i < exports->NumberOfNames; i++)
            {
                if (strcmp((const char*)(base + names[i]), name) != 0)
                {
                    continue;
                }

                DWORD address     = functions[ordinals[i]];
                bool  isForwarder = address >= directory->VirtualAddress && address < directory->VirtualAddress + directory->Size;
                return isForwarder ? nullptr : (void*)(base + address);
            }
            return nullptr;
        }

        /*
         * enable() steps
         */

        /* Relative to xiloader.exe, not the working directory, which depends on the launcher. */
        std::string resolveRegFilePath(const std::string& path)
        {
            return std::filesystem::path(path).has_root_path() ? path : exeDirectory() + path;
        }

        /* Loads a .reg file into list. Returns the number of values, or -1 if the file cannot be read. */
        int loadInto(ValueList& list, const std::string& path)
        {
            auto contents = regfile::load(path, g_RootKey);
            if (!contents)
            {
                return -1;
            }

            for (const auto& line : contents->skippedLines)
            {
                console::output(color::warning, "--registry: %s: not loaded: %s", path.c_str(), line.c_str());
            }
            for (auto& value : contents->values)
            {
                list.set(std::move(value));
            }
            return (int)contents->values.size();
        }

        std::string installFolder(const char* product)
        {
            const RegistryValue* value = findValue(g_RootKey + "\\InstallFolder", product);
            if (!value || value->type != REG_SZ || value->data.empty())
            {
                return "";
            }
            return stringData(*value);
        }

        std::string joinPath(const std::string& folder, const char* file)
        {
            bool needsSeparator = !folder.empty() && folder.back() != '\\';
            return folder + (needsSeparator ? "\\" : "") + file;
        }

        bool fileExists(const std::string& path)
        {
            return ::GetFileAttributesA(path.c_str()) != INVALID_FILE_ATTRIBUTES;
        }

        /* InstallFolder 0001 = FINAL FANTASY XI, 1000 = PlayOnlineViewer. */
        bool findClientDlls(int lang)
        {
            const std::string ffxiFolder   = installFolder("0001");
            const std::string viewerFolder = installFolder("1000");

            const std::string polcore  = joinPath(viewerFolder, lang == Language::European ? "viewer\\com\\polcoreeu.dll" : "viewer\\com\\polcore.dll");
            const std::string ffxi     = joinPath(ffxiFolder, "FFXi.dll");
            const std::string ffxiMain = joinPath(ffxiFolder, "FFXiMain.dll");

            for (const auto& dll : { polcore, ffxi, ffxiMain })
            {
                if (!fileExists(dll))
                {
                    console::output(color::error, "--registry: InstallFolder 0001/1000 do not point at a client (missing %s)", dll.c_str());
                    return false;
                }
            }

            g_ComClasses = {
                { "polcore", CLSID_POLCoreCom[lang], polcore },
                { "FFXiEntry", CLSID_FFXiEntry, ffxi },
                { "FxFileManager", CLSID_FxFileManager, ffxi },
                { "GameMain", CLSID_GameMain, ffxiMain },
            };
            return true;
        }

        /* combase.dll holds the real CoCreateInstance on Windows 8 and later; ole32 forwards to it. */
        void findCoCreateInstance()
        {
            HMODULE combase = ::LoadLibraryW(L"combase.dll");
            if (combase)
            {
                Real_CoCreateInstance = (decltype(Real_CoCreateInstance))findExport(combase, "CoCreateInstance");
            }
            if (!Real_CoCreateInstance)
            {
                Real_CoCreateInstance = CoCreateInstance;
            }
        }

        /*
         * The registry functions the client calls, RegOpenKeyA and RegDeleteKeyA (they can name the sandbox by path),
         * and CoCreateInstance. Anything else used on a sandbox key's handle fails (see openSandboxKey).
         */
        const std::pair<PVOID*, PVOID> g_Hooks[] = {
            { &(PVOID&)Real_RegOpenKeyExA, Mine_RegOpenKeyExA },
            { &(PVOID&)Real_RegOpenKeyA, Mine_RegOpenKeyA },
            { &(PVOID&)Real_RegCreateKeyExA, Mine_RegCreateKeyExA },
            { &(PVOID&)Real_RegQueryValueExA, Mine_RegQueryValueExA },
            { &(PVOID&)Real_RegSetValueExA, Mine_RegSetValueExA },
            { &(PVOID&)Real_RegDeleteKeyA, Mine_RegDeleteKeyA },
            { &(PVOID&)Real_RegCloseKey, Mine_RegCloseKey },
            { &(PVOID&)Real_CoCreateInstance, Mine_CoCreateInstance },
        };

        LONG attachHooks()
        {
            DetourTransactionBegin();
            DetourUpdateThread(GetCurrentThread());
            for (const auto& [real, mine] : g_Hooks)
            {
                DetourAttach(real, mine);
            }
            return DetourTransactionCommit();
        }

        void detachHooks()
        {
            DetourTransactionBegin();
            DetourUpdateThread(GetCurrentThread());
            for (const auto& [real, mine] : g_Hooks)
            {
                DetourDetach(real, mine);
            }
            DetourTransactionCommit();
        }
    } // namespace

    bool registry::enable(const std::string& regFileArg, int lang)
    {
        lang = std::clamp(lang, 0, 2);

        const std::string regFile = resolveRegFilePath(regFileArg);
        g_RootKey                 = functions::GetRegistryPlayOnlineKey(lang);
        InitializeCriticalSection(&g_StoreLock);

        int count = loadInto(g_RegFileValues, regFile);
        if (count < 0)
        {
            console::output(color::error, "--registry: cannot read %s", regFile.c_str());
            return false;
        }
        if (count == 0)
        {
            console::output(color::error, "--registry: %s has no values under HKLM\\%s", regFile.c_str(), g_RootKey.c_str());
            return false;
        }

        if (!findClientDlls(lang))
        {
            return false;
        }

        findCoCreateInstance();
        NtQueryKey = (NtQueryKey_t)(void*)::GetProcAddress(::GetModuleHandleA("ntdll.dll"), "NtQueryKey");

        LONG status = attachHooks();
        if (status != NO_ERROR)
        {
            console::output(color::error, "--registry: hooking the Windows registry and COM functions failed (%ld)", status);
            return false;
        }
        g_Active = true;

        console::output(color::success, "Registry sandbox: HKLM\\%s from %s (%d values), Windows registry not used.", g_RootKey.c_str(), regFile.c_str(), count);
        console::output(color::success, "Client: %s", installFolder("0001").c_str());
        return true;
    }

    void registry::disable()
    {
        if (!g_Active)
        {
            return;
        }

        detachHooks();
        g_Active = false;
    }

} // namespace xiloader
