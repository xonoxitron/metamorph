rule Morphd_FrameParser_Vulnerable
{
    meta:
        description = "Unchecked declared length memcpy in morphd frame_parse (synthetic CVE-2026-0001)"
        cve = "CVE-2026-0001"
        author = "metamorph example"
        severity = "high"
    strings:
        $s1 = "frame ok: len=%u first=%02x%02x" ascii
        $s2 = "parse error" ascii
        $fixed_guard = "frame length exceeds max" ascii
    condition:
        $s1 and $s2 and not $fixed_guard
}
