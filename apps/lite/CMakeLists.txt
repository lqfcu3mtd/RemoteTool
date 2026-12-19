# Internal integration builds only. No dependency on Legacy entry points.
add_library(lite_app STATIC model.cpp link.cpp ssh_access.cpp)
target_link_libraries(lite_app PUBLIC rmt_core)
target_include_directories(lite_app PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(lite_app PUBLIC UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)

# Some localized cl.exe installations report a different /showIncludes
# prefix during CMake detection and compilation. Keep the shared Lite ABI
# consistent even when Ninja has no implicit header dependencies.
if(MSVC AND CMAKE_GENERATOR MATCHES "Ninja")
    set_property(SOURCE model.cpp main.cpp ssh_access.cpp
        "${PROJECT_SOURCE_DIR}/tests/integration/lite_ssh_test.cpp"
        "${PROJECT_SOURCE_DIR}/tests/integration/lite_model_test.cpp"
        APPEND PROPERTY OBJECT_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/model.h")
    set_property(SOURCE model.cpp link.cpp
        "${PROJECT_SOURCE_DIR}/tests/integration/lite_link_test.cpp"
        APPEND PROPERTY OBJECT_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/link.h")
    set_property(SOURCE main.cpp APPEND PROPERTY OBJECT_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/ui_ids.h")
    set_property(SOURCE model.cpp ssh_access.cpp APPEND PROPERTY OBJECT_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/ssh_access.h")
    set_property(SOURCE model.cpp APPEND PROPERTY OBJECT_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/name_query.h")
    set_property(SOURCE lite.rc APPEND PROPERTY OBJECT_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/lite.manifest")
endif()

foreach(role IN ITEMS RemoteM RemoteE)
    add_executable(${role} WIN32 main.cpp lite.rc)
    target_compile_definitions(${role} PRIVATE RMT_LITE_COMPANY=$<STREQUAL:${role},RemoteM>)
    target_link_libraries(${role} PRIVATE lite_app comctl32 uxtheme dwmapi)
    set_target_properties(${role} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lite-0.3.0")
    if(MINGW)
        target_link_options(${role} PRIVATE -municode)
    endif()
    cbmk_set_link_flags(${role})
    cbmk_copy_mingw_runtime(${role})
    cbmk_shadow_default_manifest(${role})
endforeach()

foreach(test IN ITEMS lite_model_test lite_link_test lite_ssh_test)
    add_executable(${test} "${PROJECT_SOURCE_DIR}/tests/integration/${test}.cpp")
    target_link_libraries(${test} PRIVATE lite_app)
    add_test(NAME ${test} COMMAND ${test})
    set_tests_properties(${test} PROPERTIES TIMEOUT 40)
endforeach()
foreach(test IN ITEMS lite_gui_smoke lite_presence_gui)
    add_test(NAME ${test} COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/tests/integration/${test}.py"
        --m "$<TARGET_FILE:RemoteM>" --e "$<TARGET_FILE:RemoteE>")
    set_tests_properties(${test} PROPERTIES TIMEOUT 55 RESOURCE_LOCK lite_gui)
endforeach()

# The bundle is local to the opt-in build tree. It cannot populate dist/.
if(MSVC AND CMAKE_BUILD_TYPE STREQUAL "Release"
        AND CMAKE_MSVC_RUNTIME_LIBRARY STREQUAL "MultiThreaded")
    set(bundle "${CMAKE_CURRENT_BINARY_DIR}/lite-0.3.0-bundle")
    set(archive "${CMAKE_BINARY_DIR}/RemoteTool-Lite-0.3.0-x64.zip")
    add_custom_target(lite_bundle
        COMMAND ${CMAKE_COMMAND} -E make_directory "${bundle}"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "$<TARGET_FILE:RemoteM>" "$<TARGET_FILE:RemoteE>"
            "${PROJECT_SOURCE_DIR}/docs/LITE_LOCAL.md" "${bundle}"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${PROJECT_SOURCE_DIR}/third_party/asio/asio/LICENSE_1_0.txt"
            "${bundle}/ASIO-LICENSE.txt"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${PROJECT_SOURCE_DIR}/third_party/mbedtls/LICENSE"
            "${bundle}/MBEDTLS-LICENSE.txt"
        COMMAND ${CMAKE_COMMAND} -E chdir "${bundle}"
            ${CMAKE_COMMAND} -E tar cf "${archive}" --format=zip --
            RemoteM.exe RemoteE.exe LITE_LOCAL.md ASIO-LICENSE.txt MBEDTLS-LICENSE.txt
        BYPRODUCTS "${archive}"
        DEPENDS RemoteM RemoteE
        VERBATIM)
    add_custom_target(lite_local_bundle DEPENDS lite_bundle)
endif()
