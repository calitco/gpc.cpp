cmake_minimum_required(VERSION 3.16)
project(globalprotect_cpp CXX)

include(GNUInstallDirs)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

add_compile_options(-Wall -Wextra -Wpedantic)

find_package(OpenSSL REQUIRED)
find_package(CURL REQUIRED)

add_library(gpcore STATIC
  src/security_options.cpp
  src/random.cpp
  src/html_escape.cpp
  src/html_form.cpp
  src/net_common.cpp
  src/trace.cpp
  src/cert_policy.cpp
  src/auth_server.cpp
  src/callback_listener.cpp
  src/secret_transport.cpp
  src/service_key.cpp
  src/http_client.cpp
  src/cookie_store.cpp
  src/xml.cpp
  src/json.cpp
  src/posture.cpp
  src/gui.cpp
  src/aead.cpp
  src/ws.cpp
  src/service_daemon.cpp
  src/gp_protocol.cpp
  src/gateway_client.cpp
  src/tunnel_client.cpp
  src/tls_probe.cpp
  src/client_flow.cpp
  src/session_controller.cpp
)
target_include_directories(gpcore PUBLIC include)
# Internal POSIX helpers are exposed to tests and the demo only.
target_include_directories(gpcore PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>)
target_link_libraries(gpcore PUBLIC OpenSSL::SSL OpenSSL::Crypto CURL::libcurl)

# ---- Optional parts --------------------------------------------------------
# AUTO builds a part when its libraries are present; ON requires them.
set(GPC_OPENCONNECT AUTO CACHE STRING "libopenconnect tunnel backend (AUTO, ON, OFF)")
set(GPC_NETWORKMANAGER AUTO CACHE STRING "NetworkManager tunnel backend (AUTO, ON, OFF)")
set(GPC_DESKTOP AUTO CACHE STRING "GTK sign-in window and app (AUTO, ON, OFF)")
set_property(CACHE GPC_OPENCONNECT GPC_NETWORKMANAGER GPC_DESKTOP PROPERTY STRINGS AUTO ON OFF)
find_package(PkgConfig)

# gpc_optional(<result> <AUTO|ON|OFF> <prefix> <pkg-config modules>...)
function(gpc_optional result setting prefix)
  set(${result} OFF PARENT_SCOPE)
  if(setting STREQUAL "OFF")
    return()
  endif()
  if(PkgConfig_FOUND)
    pkg_check_modules(${prefix} IMPORTED_TARGET GLOBAL ${ARGN})
  endif()
  if(${prefix}_FOUND)
    set(${result} ON PARENT_SCOPE)
  elseif(setting STREQUAL "ON")
    message(FATAL_ERROR "required libraries not found: ${ARGN}")
  endif()
endfunction()

gpc_optional(HAVE_OPENCONNECT "${GPC_OPENCONNECT}" OPENCONNECT openconnect>=8.20)
gpc_optional(HAVE_LIBNM "${GPC_NETWORKMANAGER}" LIBNM libnm>=1.20)
gpc_optional(HAVE_DESKTOP "${GPC_DESKTOP}" DESKTOP
             gtk4>=4.10 libadwaita-1>=1.5 webkitgtk-6.0>=2.40)
message(STATUS "Tunnel backends: openconnect=${HAVE_OPENCONNECT} networkmanager=${HAVE_LIBNM}")
message(STATUS "Desktop (GTK) parts: ${HAVE_DESKTOP}")

add_library(gpbackends STATIC src/tunnel_backends.cpp)
target_link_libraries(gpbackends PUBLIC gpcore)
if(HAVE_OPENCONNECT)
  target_sources(gpbackends PRIVATE src/openconnect_transport.cpp)
  target_compile_definitions(gpbackends PUBLIC GPC_HAVE_OPENCONNECT)
  target_link_libraries(gpbackends PRIVATE PkgConfig::OPENCONNECT)
endif()
if(HAVE_LIBNM)
  target_sources(gpbackends PRIVATE src/nm_transport.cpp)
  target_compile_definitions(gpbackends PUBLIC GPC_HAVE_LIBNM)
  target_link_libraries(gpbackends PRIVATE PkgConfig::LIBNM)
endif()

enable_testing()

set(GP_TESTS
  test_options
  test_random
  test_html_escape
  test_html_form
  test_cert_policy
  test_auth_server
  test_callback_listener
  test_secret_transport
  test_service_key
  test_http_client
  test_cookie_store
  test_xml
  test_json
  test_posture
  test_gui
  test_aead
  test_ws
  test_service_daemon
  test_gp_protocol
  test_gateway_client
  test_tunnel_client
  test_client_flow
  test_tls_probe
  test_session_controller
)

foreach(t ${GP_TESTS})
  add_executable(${t} tests/${t}.cpp)
  target_link_libraries(${t} PRIVATE gpcore)
  add_test(NAME ${t} COMMAND ${t})
endforeach()

add_executable(gp_auth_demo examples/gp_auth_demo.cpp)
target_link_libraries(gp_auth_demo PRIVATE gpcore)

add_executable(test_backends tests/test_backends.cpp)
target_link_libraries(test_backends PRIVATE gpbackends)
add_test(NAME test_backends COMMAND test_backends)

# Used by tests/integration against a fake gateway; not a ctest.
if(HAVE_OPENCONNECT OR HAVE_LIBNM)
  add_executable(transport_check tests/integration/transport_check.cpp)
  target_link_libraries(transport_check PRIVATE gpbackends)
endif()

# The command-line client, with whichever tunnel backends were found.
add_executable(gpclient apps/gpclient.cpp)
target_link_libraries(gpclient PRIVATE gpbackends)
target_compile_definitions(gpclient PRIVATE GPC_LIBEXEC_DIR="${CMAKE_INSTALL_FULL_LIBEXECDIR}")

if(HAVE_DESKTOP)
  add_library(gpdesktop STATIC src/desktop/login_view.cpp)
  target_link_libraries(gpdesktop PUBLIC gpcore PkgConfig::DESKTOP)
  add_executable(gpc-login apps/gpc_login.cpp)
  target_link_libraries(gpc-login PRIVATE gpdesktop)
  # The GNOME app: it connects through the tunnel backends.
  add_executable(gpc apps/gpc.cpp src/desktop/app.cpp src/desktop/settings.cpp)
  target_link_libraries(gpc PRIVATE gpdesktop gpbackends)
endif()
