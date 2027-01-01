cmake_minimum_required(VERSION 3.22.1)
project(qobuzapi_core LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# The bounded libcurl transport in api/curl_http.cc links CURL::libcurl
# directly. On desktop find the system curl when the consumer has not already
# provided the target; on Android the application includes ArcAndroidCurl.cmake
# before this file (see doc_QobuzApi/manual.tex and test_QobuzApi/android_example).
if(NOT TARGET CURL::libcurl AND NOT ANDROID)
    find_package(CURL REQUIRED)
endif()
if(NOT TARGET CURL::libcurl)
    message(FATAL_ERROR
        "src_QobuzApi: no CURL::libcurl target. Provide one before add_subdirectory() "
        "(desktop: find_package(CURL) or vendored curl; Android: include ArcAndroidCurl.cmake).")
endif()

# Reusable native engine (HTTP, tagging, hashing, JSON) from the
# src_ArchiveEngine submodule. On desktop CURL::libcurl is found by arc_net;
# on Android the application includes ArcAndroidCurl.cmake before this file.
# ArchiveEngine uses "first inclusion wins": if the application already
# configured its own copy with the needed modules, reuse its targets; if it
# configured a copy without them, fail with a clear message below instead of
# silently missing arc_net/arc_tag/arc_json.
if(NOT TARGET arc_util OR NOT TARGET arc_net OR NOT TARGET arc_tag OR
   NOT TARGET arc_json)
    set(ARC_BUILD_ARCHIVE OFF CACHE BOOL "" FORCE)
    set(ARC_BUILD_NET ON CACHE BOOL "" FORCE)
    set(ARC_BUILD_TAG ON CACHE BOOL "" FORCE)
    set(ARC_BUILD_JSON ON CACHE BOOL "" FORCE)
    add_subdirectory(
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/src_ArchiveEngine
        ${CMAKE_CURRENT_BINARY_DIR}/archive_engine
    )
endif()
foreach(_arc_required arc_util arc_net arc_tag arc_json)
    if(NOT TARGET ${_arc_required})
        message(FATAL_ERROR
            "src_QobuzApi: required ArchiveEngine target '${_arc_required}' is missing. "
            "If the application already added src_ArchiveEngine before src_QobuzApi, "
            "configure it with ARC_BUILD_NET=ON, ARC_BUILD_TAG=ON and ARC_BUILD_JSON=ON "
            "(ArchiveEngine uses first inclusion wins), or add src_QobuzApi first.")
    endif()
endforeach()

# Portable Qobuz protocol core (modern OAuth/session/signing, file/url DASH
# descriptors, segment crypto, typed catalog/lyrics models). Kept internal to
# the library; the public facade is api/service.hh.
set(PROTO_SOURCES
    core/proto/src/bytes.cpp
    core/proto/src/client.cpp
    core/proto/src/crypto_aes.cpp
    core/proto/src/crypto_base64.cpp
    core/proto/src/crypto_md5.cpp
    core/proto/src/crypto_sha256.cpp
    core/proto/src/http.cpp
    core/proto/src/json.cpp
    core/proto/src/models.cpp
    core/proto/src/signing.cpp
    core/proto/src/streaming.cpp
)

# Platform-agnostic API library — no JNI here (Android glue is a recipe in
# doc_QobuzApi; the runnable developer example is in test_QobuzApi).
add_library(kobuzapi_core STATIC
    core/errors.cc
    core/json.cc
    core/credentials.cc
    core/models.cc
    api/curl_http.cc
    api/transport.cc
    api/requests.cc
    api/service.cc
    metadata/extractor.cc
    metadata/performers.cc
    metadata/embedder.cc
    metadata/mp4_tag.cc
    download/download.cc
    ${PROTO_SOURCES}
)

target_include_directories(kobuzapi_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party
)
target_include_directories(kobuzapi_core PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/core/proto/include
)
target_compile_features(kobuzapi_core PUBLIC cxx_std_17)

target_link_libraries(kobuzapi_core PUBLIC arc_util arc_net arc_tag arc_json)
target_link_libraries(kobuzapi_core PRIVATE CURL::libcurl)
