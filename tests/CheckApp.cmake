if (NOT DEFINED APP OR NOT DEFINED EXPECT_EXIT)
  message(FATAL_ERROR "APP and EXPECT_EXIT are required")
endif()

execute_process(
  COMMAND "${APP}" ${APP_ARGS}
  RESULT_VARIABLE actual_exit
  OUTPUT_VARIABLE app_stdout
  ERROR_VARIABLE app_stderr
)

set(app_output "${app_stdout}${app_stderr}")
if (NOT "${actual_exit}" STREQUAL "${EXPECT_EXIT}")
  message(FATAL_ERROR
    "Expected exit code ${EXPECT_EXIT}, got ${actual_exit}.\n"
    "stdout:\n${app_stdout}\nstderr:\n${app_stderr}")
endif()

if (DEFINED EXPECT_TEXT AND NOT "${EXPECT_TEXT}" STREQUAL "")
  string(FIND "${app_output}" "${EXPECT_TEXT}" expected_text_position)
  if (expected_text_position EQUAL -1)
    message(FATAL_ERROR
      "Expected output to contain [${EXPECT_TEXT}].\n"
      "stdout:\n${app_stdout}\nstderr:\n${app_stderr}")
  endif()
endif()
