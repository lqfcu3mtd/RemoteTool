if(NOT DEFINED SOURCE_ROOT OR SOURCE_ROOT STREQUAL "")
    message(FATAL_ERROR "SOURCE_ROOT is required")
endif()

if(NOT DEFINED GIT_EXECUTABLE OR GIT_EXECUTABLE STREQUAL "")
    message(FATAL_ERROR "GIT_EXECUTABLE is required")
endif()

if(NOT DEFINED FRP_SOURCE_DIR OR FRP_SOURCE_DIR STREQUAL "")
    message(FATAL_ERROR "FRP_SOURCE_DIR is required")
endif()

set(expected_version "0.69.1")
set(expected_commit "8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb")

if(NOT RMT_FRP_VERSION STREQUAL expected_version)
    message(FATAL_ERROR "RMT_FRP_VERSION mismatch: ${RMT_FRP_VERSION}")
endif()
if(NOT RMT_FRP_COMMIT STREQUAL expected_commit)
    message(FATAL_ERROR "RMT_FRP_COMMIT mismatch: ${RMT_FRP_COMMIT}")
endif()
if(NOT RMT_FRP_TARGET STREQUAL "windows-amd64")
    message(FATAL_ERROR "RMT_FRP_TARGET mismatch: ${RMT_FRP_TARGET}")
endif()

if(NOT EXISTS "${SOURCE_ROOT}/.gitmodules" OR
   NOT EXISTS "${FRP_SOURCE_DIR}/.git")
    message(FATAL_ERROR "third_party/frp is not a git worktree")
endif()

file(READ "${SOURCE_ROOT}/.gitmodules" gitmodules)
if(NOT gitmodules MATCHES
   "path[ \t]*=[ \t]*third_party/frp([\r\n]|$)")
    message(FATAL_ERROR "third_party/frp path is missing from .gitmodules")
endif()
if(NOT gitmodules MATCHES
   "url[ \t]*=[ \t]*https://github\\.com/fatedier/frp\\.git([\r\n]|$)")
    message(FATAL_ERROR "third_party/frp URL mismatch in .gitmodules")
endif()
if(gitmodules MATCHES "(^|[\r\n])[ \t]*branch[ \t]*=")
    message(FATAL_ERROR "third_party/frp must not track a floating branch")
endif()

execute_process(
    COMMAND "${GIT_EXECUTABLE}"
        -c "safe.directory=${FRP_SOURCE_DIR}"
        -C "${FRP_SOURCE_DIR}" rev-parse HEAD
    OUTPUT_VARIABLE actual_commit
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_VARIABLE git_error
    RESULT_VARIABLE git_rc)
if(NOT git_rc EQUAL 0 OR NOT actual_commit STREQUAL expected_commit)
    message(FATAL_ERROR "FRP commit mismatch: ${actual_commit} ${git_error}")
endif()

execute_process(
    COMMAND "${GIT_EXECUTABLE}"
        -c "safe.directory=${FRP_SOURCE_DIR}"
        -C "${FRP_SOURCE_DIR}" describe --tags --exact-match
    OUTPUT_VARIABLE actual_tag
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_VARIABLE tag_error
    RESULT_VARIABLE tag_rc)
if(NOT tag_rc EQUAL 0 OR NOT actual_tag STREQUAL "v${expected_version}")
    message(FATAL_ERROR "FRP tag mismatch: ${actual_tag} ${tag_error}")
endif()

file(READ "${FRP_SOURCE_DIR}/go.mod" go_mod)
if(NOT go_mod MATCHES "(^|\n)go 1\\.25\\.0\r?(\n|$)")
    message(FATAL_ERROR "FRP go.mod no longer requires Go 1.25.0")
endif()
