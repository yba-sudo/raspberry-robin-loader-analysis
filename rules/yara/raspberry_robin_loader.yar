import "pe"

rule DOTNET_RegAsm_Loader_icaurkexplort_exact
{
    meta:
        author = "Yassine Ben Amara"
        date = "2026-12-29"
        description = "Exact names from the analysed .NET loader"
        sha256 = "5c5f02d21995bcaa94b3a0ff9134cabfdac58ace5de055ccb884b22662d27e8c"
    strings:
        $ns  = "Chaky_lualoolDac" ascii
        $c1  = "sprcsoft_ManSPnf" ascii
        $c2  = "XM63d_Utilitvvaxs" ascii
        $fn  = "icaurkexplort_ni.dll" wide
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule HUNT_DOTNET_DLL_RegAsm_Unregister_Loader
{
    meta:
        author = "Yassine Ben Amara"
        date = "2026-12-29"
        description = "Hunting rule: small unsigned .NET DLL with COM unregister hook, raw memory copy and file reading. Expect false positives."
    strings:
        $a1 = "ComUnregisterFunctionAttribute" ascii
        $a2 = "ComRegisterFunctionAttribute" ascii
        $a3 = "ServicedComponent" ascii
        $a4 = "HandleProcessCorruptedStateExceptionsAttribute" ascii
        $b1 = "Marshal" ascii
        $b2 = "FileStream" ascii
        $b3 = "GetFolderPath" ascii
        $b4 = "GetDirectories" ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize < 1MB and
        pe.characteristics & pe.DLL and
        pe.imports("mscoree.dll", "_CorDllMain") and
        pe.number_of_signatures == 0 and
        all of them
}
