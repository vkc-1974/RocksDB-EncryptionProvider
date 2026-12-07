cmake_minimum_required(VERSION 3.24 FATAL_ERROR)

function(make_var_path root_dir path res)
  cmake_path(SET root_dir_norm NORMALIZE ${root_dir})
  cmake_path(APPEND root_dir_norm "${path}")
  cmake_path(SET res_tmp NORMALIZE ${root_dir_norm})
  set(${res} "${res_tmp}" PARENT_SCOPE)
endfunction()

function(normalize_env_path var res)
  cmake_path(SET tmp NORMALIZE ${var})
  set(${res} ${tmp} PARENT_SCOPE)
endfunction()

function(get_runtime_output_directory target output_dir)
  if (NOT "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}" STREQUAL "")
    if(WIN32)
      set(runtime_output_dir "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/$<CONFIG>")
    else()
      set(runtime_output_dir "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}")
    endif()
    message(STATUS "get_runtime_output_directory(), CMAKE_RUNTIME_OUTPUT_DIRECTORY: ${runtime_output_dir}")
  else()
    get_target_binary_dir(${target} runtime_output_dir)
    message(STATUS "get_runtime_output_directory(), get_target_binary_dir(${target}): ${runtime_output_dir}")
  endif()
  set(${output_dir} ${runtime_output_dir} PARENT_SCOPE)
endfunction()

function(get_target_binary_dir target output_dir)
  get_target_property(TARGET_BINARY_DIR ${target} BINARY_DIR)
  if(WIN32)
    # This workaround is necessary because CMake employs some of the most incompetent developers,
    # which results in the need for such a shitty solution.
    set(TARGET_BINARY_DIR "${TARGET_BINARY_DIR}/$<CONFIG>")
  endif()
  set(${output_dir} ${TARGET_BINARY_DIR} PARENT_SCOPE)
endfunction()

function(copy_imported_locations target library)
  # Check if the target exists
  if(NOT TARGET ${target})
    message(FATAL_ERROR "Target ${target} does not exist.")
  endif()
  # Check if the library exists
  if(NOT TARGET ${library})
    message(FATAL_ERROR "Library ${library} does not exist.")
  endif()
  # Check build configurations available
  get_target_property(build_cfgs ${library} IMPORTED_CONFIGURATIONS)
  set(property_name "")
  message("${library} [IMPORTED_CONFIGURATIONS]: ${build_cfgs}")
  string(TOUPPER ${CMAKE_BUILD_TYPE} build_type_upper)
  if(build_cfgs)
    string(REPLACE ";" ";" config_list "${build_cfgs}")
    foreach(config_list_item ${config_list})
      message("${library} check [${config_list_item}] vs [${build_type_upper}]")
      string(TOUPPER ${config_list_item} config_item)
      if(${config_item} STREQUAL "${build_type_upper}" AND "${build_type_upper}" STREQUAL "DEBUG")
        set(property_name "IMPORTED_LOCATION_DEBUG")
        message("${library} use [${property_name}]")
        break()
      elseif(${config_item} STREQUAL "${build_type_upper}" AND "${build_type_upper}" STREQUAL "RELEASE")
        set(property_name "IMPORTED_LOCATION_RELEASE")
        message("${library} use [${property_name}]")
        break()
      endif()
    endforeach()
  endif()
  # There are no imported libraries for current build configuration
  if(property_name STREQUAL "")
    # Check if there is IMPORTED_LOCATION property
    get_target_property(imported_libs ${library} "IMPORTED_LOCATION")
    if(imported_libs)
      set(property_name "IMPORTED_LOCATION")
    else()
      # Use `Release` imported libraries
      if(build_cfgs)
        if(config_list)
          set(property_name "IMPORTED_LOCATION_RELEASE")
        endif()
      endif()
    endif()
  endif()
  get_target_property(imported_libs ${library} "${property_name}")
  get_runtime_output_directory(${target} dst_dir)
  message("${library} [${property_name}]: ${imported_libs}")
  if(imported_libs)
    foreach(_lib ${imported_libs})
      message(STATUS "TARGET ${target} POST_BUILD copy \"${_lib}\" to \"${dst_dir}\"")
      add_custom_command(TARGET ${target} POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${_lib}"
        "${dst_dir}")
    endforeach()
  else()
    message(WARNING
      "Unable to extract imported list the library \"${library}\" passed for current build configuration \"${CMAKE_BUILD_TYPE}\"")
  endif()
endfunction()

function(copy_files_at_post_build target library property_name)
  # Check if the target exists
  if (NOT TARGET ${target})
    message(FATAL_ERROR "Target ${target} does not exist.")
  endif()

  # Check if the library exists
  if (NOT TARGET ${library})
    message(FATAL_ERROR "Library ${library} does not exist.")
  endif()

  # Get the property from the library
  get_target_property(property_value ${library} ${property_name})

  # Check if the property was found
  if (property_value STREQUAL "PROPERTY_NOT_FOUND")
    message(FATAL_ERROR "Property ${property_name} not found in library ${library}.")
  endif()

  # Iterate over the property values and add custom commands to copy files
  if (property_value)
    foreach(_lib ${property_value})
      add_custom_command(TARGET ${target} POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
        ${_lib}
        $<TARGET_FILE_DIR:${target}>)
    endforeach()
  endif()
endfunction()
