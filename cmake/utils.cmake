cmake_minimum_required(VERSION 3.24 FATAL_ERROR)

#
# Joins `root_dir` and `path` into a normalized absolute path.
#
# Both parts are normalized before they are joined, so redundant separators,
# "." and ".." components are resolved consistently (also for a relative
# `path`, which is resolved against the current binary directory).
#
function(make_var_path root_dir path res)
  cmake_path(SET root_dir_norm NORMALIZE "${root_dir}")
  cmake_path(SET path_norm NORMALIZE "${path}")
  cmake_path(APPEND root_dir_norm "${path_norm}")
  cmake_path(SET res_tmp NORMALIZE "${root_dir_norm}")
  set(${res} "${res_tmp}" PARENT_SCOPE)
endfunction()

#
# Normalizes a path taken from the environment (e.g. `VCINSTALLDIR`).
#
function(normalize_env_path var res)
  cmake_path(SET tmp NORMALIZE "${var}")
  set(${res} "${tmp}" PARENT_SCOPE)
endfunction()
