# Tests tools functions and types.

$ToolsTests = ""
# TODO: read options sets from project.ini
$OptionSets = "md5 sha1 sha224 sha512 all" -split " "

. .\test_functions.ps1

$TestExecutablesDirectory = GetTestExecutablesDirectory

If (-Not (Test-Path ${TestExecutablesDirectory}))
{
	Write-Error "Missing test executables directory"

	Exit ${ExitFailure}
}

$Result = ${ExitSuccess}

Exit ${Result}
