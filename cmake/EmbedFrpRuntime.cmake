include_guard(GLOBAL)

function(rmt_embed_frp_runtime)
    if(NOT ARGC EQUAL 8)
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: expected exactly TARGET <t> ROLE <role> "
            "BUNDLE_DIR <absolute-dir> DEFAULTS <absolute-json>")
    endif()

    cmake_parse_arguments(PARSE_ARGV 0 RMT ""
        "TARGET;ROLE;BUNDLE_DIR;DEFAULTS" "")
    if(RMT_UNPARSED_ARGUMENTS)
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: unexpected arguments: "
            "${RMT_UNPARSED_ARGUMENTS}")
    endif()
    if(RMT_KEYWORDS_MISSING_VALUES)
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: missing values for: "
            "${RMT_KEYWORDS_MISSING_VALUES}")
    endif()
    foreach(_required IN ITEMS TARGET ROLE BUNDLE_DIR DEFAULTS)
        if(NOT DEFINED RMT_${_required} OR RMT_${_required} STREQUAL "")
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: ${_required} is required")
        endif()
    endforeach()

    if(NOT WIN32)
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: Win32 resources require a Windows target")
    endif()
    if(NOT TARGET "${RMT_TARGET}")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: target '${RMT_TARGET}' does not exist")
    endif()
    get_target_property(_aliased_target "${RMT_TARGET}" ALIASED_TARGET)
    if(_aliased_target)
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: target '${RMT_TARGET}' must not be an alias")
    endif()
    get_target_property(_imported_target "${RMT_TARGET}" IMPORTED)
    if(_imported_target)
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: target '${RMT_TARGET}' must not be imported")
    endif()
    get_target_property(_target_type "${RMT_TARGET}" TYPE)
    if(NOT _target_type STREQUAL "EXECUTABLE")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: target '${RMT_TARGET}' must be an executable")
    endif()
    get_target_property(_already_embedded "${RMT_TARGET}"
        RMT_FRP_RUNTIME_EMBEDDED)
    if(_already_embedded)
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: target '${RMT_TARGET}' already has an "
            "embedded FRP runtime")
    endif()

    if(RMT_ROLE STREQUAL "RemoteM")
        set(_expected_kinds frpc frps)
    elseif(RMT_ROLE STREQUAL "RemoteS")
        set(_expected_kinds frps)
    elseif(RMT_ROLE STREQUAL "RemoteE")
        set(_expected_kinds frpc)
    else()
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: ROLE must be RemoteM, RemoteS, or RemoteE; "
            "got '${RMT_ROLE}'")
    endif()

    cmake_path(IS_ABSOLUTE RMT_BUNDLE_DIR _bundle_is_absolute)
    if(NOT _bundle_is_absolute)
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: BUNDLE_DIR must be absolute: "
            "'${RMT_BUNDLE_DIR}'")
    endif()
    cmake_path(IS_ABSOLUTE RMT_DEFAULTS _defaults_is_absolute)
    if(NOT _defaults_is_absolute)
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: DEFAULTS must be an absolute JSON path: "
            "'${RMT_DEFAULTS}'")
    endif()
    if(NOT IS_DIRECTORY "${RMT_BUNDLE_DIR}")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: bundle directory does not exist: "
            "'${RMT_BUNDLE_DIR}'")
    endif()
    if(NOT EXISTS "${RMT_DEFAULTS}" OR IS_DIRECTORY "${RMT_DEFAULTS}")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: defaults JSON does not exist or is not a "
            "file: '${RMT_DEFAULTS}'")
    endif()

    file(REAL_PATH "${RMT_BUNDLE_DIR}" _bundle_dir)
    file(REAL_PATH "${RMT_DEFAULTS}" _defaults_path)
    set(_manifest_candidate "${_bundle_dir}/frp-manifest.json")
    if(NOT EXISTS "${_manifest_candidate}" OR
       IS_DIRECTORY "${_manifest_candidate}")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: bundle manifest does not exist: "
            "'${_manifest_candidate}'")
    endif()
    file(REAL_PATH "${_manifest_candidate}" _manifest_path)

    file(READ "${_manifest_path}" _manifest_json)
    string(JSON _manifest_root_type ERROR_VARIABLE _manifest_json_error
        TYPE "${_manifest_json}")
    if(NOT _manifest_json_error STREQUAL "NOTFOUND")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: invalid bundle manifest JSON "
            "'${_manifest_path}': ${_manifest_json_error}")
    endif()
    if(NOT _manifest_root_type STREQUAL "OBJECT")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: bundle manifest root must be an object")
    endif()

    string(JSON _manifest_member_count LENGTH "${_manifest_json}")
    set(_manifest_members)
    if(_manifest_member_count GREATER 0)
        math(EXPR _manifest_last_member "${_manifest_member_count} - 1")
        foreach(_member_index RANGE 0 ${_manifest_last_member})
            string(JSON _member_name MEMBER "${_manifest_json}"
                ${_member_index})
            list(APPEND _manifest_members "${_member_name}")
        endforeach()
    endif()
    list(SORT _manifest_members)
    set(_expected_manifest_members
        bundle_sha256 files frp_version schema_version target upstream_commit)
    if(NOT "${_manifest_members}" STREQUAL
       "${_expected_manifest_members}")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: bundle manifest fields must be exactly "
            "[${_expected_manifest_members}]; got [${_manifest_members}]")
    endif()
    foreach(_top_level_field IN LISTS _expected_manifest_members)
        string(REGEX MATCHALL
            "\"${_top_level_field}\"[ \t\r\n]*:"
            _top_level_field_matches "${_manifest_json}")
        list(LENGTH _top_level_field_matches _top_level_field_count)
        if(NOT _top_level_field_count EQUAL 1)
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: manifest field "
                "'${_top_level_field}' must occur exactly once")
        endif()
    endforeach()

    foreach(_string_field IN ITEMS
            frp_version upstream_commit target bundle_sha256)
        string(JSON _field_type TYPE "${_manifest_json}" ${_string_field})
        if(NOT _field_type STREQUAL "STRING")
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: manifest field '${_string_field}' "
                "must be a string")
        endif()
    endforeach()
    string(JSON _schema_type TYPE "${_manifest_json}" schema_version)
    if(NOT _schema_type STREQUAL "NUMBER")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: manifest schema_version must be a number")
    endif()
    string(JSON _files_type TYPE "${_manifest_json}" files)
    if(NOT _files_type STREQUAL "ARRAY")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: manifest files must be an array")
    endif()

    string(JSON _schema_version GET "${_manifest_json}" schema_version)
    string(JSON _frp_version GET "${_manifest_json}" frp_version)
    string(JSON _upstream_commit GET "${_manifest_json}" upstream_commit)
    string(JSON _frp_target GET "${_manifest_json}" target)
    string(JSON _bundle_sha GET "${_manifest_json}" bundle_sha256)
    if(NOT _schema_version MATCHES "^[0-9]+$" OR
       NOT _schema_version STREQUAL "1")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: manifest schema_version must be exactly 1")
    endif()
    if(NOT _frp_version STREQUAL "0.69.1")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: manifest frp_version must be exactly "
            "0.69.1; got '${_frp_version}'")
    endif()
    if(NOT _upstream_commit STREQUAL
       "8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: manifest upstream_commit does not match "
            "the pinned FRP commit")
    endif()
    if(NOT _frp_target STREQUAL "windows-amd64")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: manifest target must be exactly "
            "windows-amd64; got '${_frp_target}'")
    endif()
    string(LENGTH "${_bundle_sha}" _bundle_sha_length)
    if(NOT _bundle_sha_length EQUAL 64 OR
       NOT _bundle_sha MATCHES "^[0-9a-f]+$")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: manifest bundle_sha256 must be exactly "
            "64 lowercase hexadecimal characters")
    endif()

    list(LENGTH _expected_kinds _expected_file_count)
    string(JSON _manifest_file_count LENGTH "${_manifest_json}" files)
    if(NOT _manifest_file_count EQUAL _expected_file_count)
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: ROLE ${RMT_ROLE} requires an input "
            "manifest containing exactly [${_expected_kinds}], but the "
            "manifest has ${_manifest_file_count} file entries; automatic "
            "role pruning is not performed")
    endif()
    set(_expected_file_members file_name kind resource_id sha256 size)
    foreach(_file_field IN LISTS _expected_file_members)
        string(REGEX MATCHALL
            "\"${_file_field}\"[ \t\r\n]*:"
            _file_field_matches "${_manifest_json}")
        list(LENGTH _file_field_matches _file_field_count)
        if(NOT _file_field_count EQUAL _manifest_file_count)
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: manifest file field '${_file_field}' "
                "must occur exactly once per file entry")
        endif()
    endforeach()

    set(_seen_kinds)
    set(_payload_paths)
    math(EXPR _manifest_last_file "${_manifest_file_count} - 1")
    foreach(_file_index RANGE 0 ${_manifest_last_file})
        string(JSON _file_type TYPE "${_manifest_json}" files ${_file_index})
        if(NOT _file_type STREQUAL "OBJECT")
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: manifest files[${_file_index}] must "
                "be an object")
        endif()

        string(JSON _file_member_count LENGTH "${_manifest_json}"
            files ${_file_index})
        set(_file_members)
        if(_file_member_count GREATER 0)
            math(EXPR _file_last_member "${_file_member_count} - 1")
            foreach(_file_member_index RANGE 0 ${_file_last_member})
                string(JSON _file_member MEMBER "${_manifest_json}"
                    files ${_file_index} ${_file_member_index})
                list(APPEND _file_members "${_file_member}")
            endforeach()
        endif()
        list(SORT _file_members)
        if(NOT "${_file_members}" STREQUAL "${_expected_file_members}")
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: manifest files[${_file_index}] "
                "fields must be exactly [${_expected_file_members}]; got "
                "[${_file_members}]")
        endif()

        foreach(_entry_string_field IN ITEMS kind file_name sha256)
            string(JSON _entry_field_type TYPE "${_manifest_json}"
                files ${_file_index} ${_entry_string_field})
            if(NOT _entry_field_type STREQUAL "STRING")
                message(FATAL_ERROR
                    "rmt_embed_frp_runtime: manifest files[${_file_index}]."
                    "${_entry_string_field} must be a string")
            endif()
        endforeach()
        foreach(_entry_number_field IN ITEMS resource_id size)
            string(JSON _entry_field_type TYPE "${_manifest_json}"
                files ${_file_index} ${_entry_number_field})
            if(NOT _entry_field_type STREQUAL "NUMBER")
                message(FATAL_ERROR
                    "rmt_embed_frp_runtime: manifest files[${_file_index}]."
                    "${_entry_number_field} must be a number")
            endif()
        endforeach()

        string(JSON _kind GET "${_manifest_json}" files ${_file_index} kind)
        string(JSON _file_name GET "${_manifest_json}"
            files ${_file_index} file_name)
        string(JSON _resource_id GET "${_manifest_json}"
            files ${_file_index} resource_id)
        string(JSON _declared_size GET "${_manifest_json}"
            files ${_file_index} size)
        string(JSON _declared_sha GET "${_manifest_json}"
            files ${_file_index} sha256)

        if(_kind STREQUAL "frpc")
            set(_expected_file_name "frpc.exe")
            set(_expected_resource_id "50110")
        elseif(_kind STREQUAL "frps")
            set(_expected_file_name "frps.exe")
            set(_expected_resource_id "50111")
        else()
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: manifest files[${_file_index}].kind "
                "must be frpc or frps; got '${_kind}'")
        endif()
        if(NOT _kind IN_LIST _expected_kinds)
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: manifest kind '${_kind}' is not "
                "allowed for ROLE ${RMT_ROLE}; expected [${_expected_kinds}]")
        endif()
        if(_kind IN_LIST _seen_kinds)
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: manifest contains duplicate kind "
                "'${_kind}'")
        endif()
        list(APPEND _seen_kinds "${_kind}")

        if(NOT _file_name STREQUAL _expected_file_name)
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: manifest kind '${_kind}' must use "
                "file_name '${_expected_file_name}'; got '${_file_name}'")
        endif()
        if(NOT _resource_id MATCHES "^[0-9]+$" OR
           NOT _resource_id STREQUAL _expected_resource_id)
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: manifest kind '${_kind}' must use "
                "resource_id ${_expected_resource_id}; got '${_resource_id}'")
        endif()
        if(NOT _declared_size MATCHES "^[1-9][0-9]*$")
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: manifest kind '${_kind}' size must "
                "be a positive integer")
        endif()
        string(LENGTH "${_declared_sha}" _declared_sha_length)
        if(NOT _declared_sha_length EQUAL 64 OR
           NOT _declared_sha MATCHES "^[0-9a-f]+$")
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: manifest kind '${_kind}' sha256 "
                "must be exactly 64 lowercase hexadecimal characters")
        endif()

        set(_payload_candidate "${_bundle_dir}/${_expected_file_name}")
        if(NOT EXISTS "${_payload_candidate}" OR
           IS_DIRECTORY "${_payload_candidate}")
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: required ${_kind} payload does not "
                "exist: '${_payload_candidate}'")
        endif()
        file(REAL_PATH "${_payload_candidate}" _payload_path)
        file(SIZE "${_payload_path}" _actual_size)
        if(NOT _actual_size STREQUAL _declared_size)
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: ${_kind} size mismatch for "
                "'${_payload_path}': manifest=${_declared_size}, "
                "actual=${_actual_size}")
        endif()
        file(SHA256 "${_payload_path}" _actual_sha)
        string(TOLOWER "${_actual_sha}" _actual_sha)
        if(NOT _actual_sha STREQUAL _declared_sha)
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: ${_kind} SHA-256 mismatch for "
                "'${_payload_path}': manifest=${_declared_sha}, "
                "actual=${_actual_sha}")
        endif()

        set(_entry_size_${_kind} "${_declared_size}")
        set(_entry_sha_${_kind} "${_declared_sha}")
        set(_entry_path_${_kind} "${_payload_path}")
        list(APPEND _payload_paths "${_payload_path}")
    endforeach()

    foreach(_expected_kind IN LISTS _expected_kinds)
        if(NOT _expected_kind IN_LIST _seen_kinds)
            message(FATAL_ERROR
                "rmt_embed_frp_runtime: manifest is missing required kind "
                "'${_expected_kind}' for ROLE ${RMT_ROLE}")
        endif()
    endforeach()

    set(_bundle_hash_input "")
    foreach(_expected_kind IN LISTS _expected_kinds)
        set(_size_variable "_entry_size_${_expected_kind}")
        set(_sha_variable "_entry_sha_${_expected_kind}")
        string(APPEND _bundle_hash_input
            "${_expected_kind}:${${_size_variable}}:${${_sha_variable}}\n")
    endforeach()
    string(SHA256 _computed_bundle_sha "${_bundle_hash_input}")
    if(NOT _computed_bundle_sha STREQUAL _bundle_sha)
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: manifest bundle_sha256 mismatch: "
            "manifest=${_bundle_sha}, computed=${_computed_bundle_sha}")
    endif()

    file(READ "${_defaults_path}" _defaults_json)
    string(JSON _defaults_root_type ERROR_VARIABLE _defaults_json_error
        TYPE "${_defaults_json}")
    if(NOT _defaults_json_error STREQUAL "NOTFOUND")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: invalid defaults JSON "
            "'${_defaults_path}': ${_defaults_json_error}")
    endif()
    if(NOT _defaults_root_type STREQUAL "OBJECT")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: defaults JSON root must be an object")
    endif()

    get_filename_component(_repository_root
        "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/.." ABSOLUTE)
    file(REAL_PATH "${_repository_root}" _repository_root)
    set(_third_party_doc_candidate
        "${_repository_root}/docs/THIRD_PARTY.md")
    set(_upstream_license_candidate
        "${_repository_root}/third_party/frp/LICENSE")
    if(NOT EXISTS "${_third_party_doc_candidate}" OR
       IS_DIRECTORY "${_third_party_doc_candidate}")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: third-party documentation is missing: "
            "'${_third_party_doc_candidate}'")
    endif()
    if(NOT EXISTS "${_upstream_license_candidate}" OR
       IS_DIRECTORY "${_upstream_license_candidate}")
        message(FATAL_ERROR
            "rmt_embed_frp_runtime: upstream FRP LICENSE is missing: "
            "'${_upstream_license_candidate}'")
    endif()
    file(REAL_PATH "${_third_party_doc_candidate}" _third_party_doc)
    file(REAL_PATH "${_upstream_license_candidate}" _upstream_license)

    file(READ "${_third_party_doc}" _third_party_text)
    file(READ "${_upstream_license}" _license_text)
    string(REPLACE "\r\n" "\n" _third_party_text "${_third_party_text}")
    string(REPLACE "\r" "\n" _third_party_text "${_third_party_text}")
    string(REPLACE "\r\n" "\n" _license_text "${_license_text}")
    string(REPLACE "\r" "\n" _license_text "${_license_text}")

    set(_notices_text "RemoteTool third-party notices\n\n")
    string(APPEND _notices_text
        "===== docs/THIRD_PARTY.md =====\n"
        "${_third_party_text}")
    if(NOT _notices_text MATCHES "\n$")
        string(APPEND _notices_text "\n")
    endif()
    string(APPEND _notices_text
        "\n===== third_party/frp/LICENSE =====\n"
        "${_license_text}")
    if(NOT _notices_text MATCHES "\n$")
        string(APPEND _notices_text "\n")
    endif()

    set(_upstream_notice_candidate
        "${_repository_root}/third_party/frp/NOTICE")
    set(_notice_input)
    if(EXISTS "${_upstream_notice_candidate}" AND
       NOT IS_DIRECTORY "${_upstream_notice_candidate}")
        file(REAL_PATH "${_upstream_notice_candidate}" _notice_input)
        file(READ "${_notice_input}" _notice_text)
        string(REPLACE "\r\n" "\n" _notice_text "${_notice_text}")
        string(REPLACE "\r" "\n" _notice_text "${_notice_text}")
        string(APPEND _notices_text
            "\n===== third_party/frp/NOTICE =====\n"
            "${_notice_text}")
        if(NOT _notices_text MATCHES "\n$")
            string(APPEND _notices_text "\n")
        endif()
    else()
        string(APPEND _notices_text
            "\n===== third_party/frp/NOTICE status =====\n"
            "upstream has no NOTICE file\n")
    endif()

    get_target_property(_target_binary_dir "${RMT_TARGET}" BINARY_DIR)
    get_filename_component(_target_binary_dir
        "${_target_binary_dir}" ABSOLUTE)
    set(_generated_dir
        "${_target_binary_dir}/rmt-embedded-runtime/${RMT_TARGET}")
    file(MAKE_DIRECTORY "${_generated_dir}")
    set(_notices_path
        "${_generated_dir}/${RMT_TARGET}.third-party-notices.txt")
    set(_rc_path "${_generated_dir}/${RMT_TARGET}.frp-runtime.rc")
    file(WRITE "${_notices_path}" "${_notices_text}")

    file(TO_CMAKE_PATH "${_manifest_path}" _manifest_rc_path)
    file(TO_CMAKE_PATH "${_defaults_path}" _defaults_rc_path)
    file(TO_CMAKE_PATH "${_notices_path}" _notices_rc_path)
    set(_rc_text
        "// Generated by rmt_embed_frp_runtime(). Do not edit.\n")
    string(APPEND _rc_text
        "50100 RCDATA \"${_manifest_rc_path}\"\n"
        "50101 RCDATA \"${_defaults_rc_path}\"\n"
        "50102 RCDATA \"${_notices_rc_path}\"\n")
    foreach(_expected_kind IN LISTS _expected_kinds)
        set(_path_variable "_entry_path_${_expected_kind}")
        file(TO_CMAKE_PATH "${${_path_variable}}" _payload_rc_path)
        if(_expected_kind STREQUAL "frpc")
            string(APPEND _rc_text
                "50110 RCDATA \"${_payload_rc_path}\"\n")
        else()
            string(APPEND _rc_text
                "50111 RCDATA \"${_payload_rc_path}\"\n")
        endif()
    endforeach()
    file(WRITE "${_rc_path}" "${_rc_text}")

    set(_configure_dependencies
        "${_manifest_path}"
        "${_defaults_path}"
        "${_third_party_doc}"
        "${_upstream_license}"
        ${_payload_paths})
    if(_notice_input)
        list(APPEND _configure_dependencies "${_notice_input}")
    endif()
    list(REMOVE_DUPLICATES _configure_dependencies)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        ${_configure_dependencies})

    set(_rc_dependencies ${_configure_dependencies} "${_notices_path}")
    set_source_files_properties("${_rc_path}" PROPERTIES
        OBJECT_DEPENDS "${_rc_dependencies}")
    target_sources("${RMT_TARGET}" PRIVATE "${_rc_path}")
    set_property(TARGET "${RMT_TARGET}" PROPERTY
        RMT_FRP_RUNTIME_EMBEDDED TRUE)

    message(STATUS
        "Embedded FRP runtime resources for ${RMT_TARGET} (${RMT_ROLE})")
endfunction()
