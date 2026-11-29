CPMAddPackage(
    NAME xipivot
    GITHUB_REPOSITORY HealsCodes/XIPivot
    GIT_TAG 9ad0a0cdfb4358ee0930e14a46791426ab7b7a27
    DOWNLOAD_ONLY YES
)
if (xipivot_ADDED)
    # XIPivot ships Visual Studio projects only; build just its Core (the DAT redirector),
    # against our own Detours target instead of the copy in its 3rdParty folder.
    file(GLOB xipivot_sources ${xipivot_SOURCE_DIR}/XIPivot.Core/src/*.cpp)

    add_library(xipivot STATIC ${xipivot_sources})

    target_include_directories(xipivot
      PUBLIC
        $<BUILD_INTERFACE:${xipivot_SOURCE_DIR}/XIPivot.Core/src>
      PRIVATE
        $<BUILD_INTERFACE:${detours_SOURCE_DIR}/detours>
    )
    target_compile_features(xipivot PRIVATE cxx_std_17)
    target_link_libraries(xipivot PRIVATE detours)
endif()
