//! For dpop.zig's tests: proofs not made by burrow.

// RFC 9449, figure 13.
pub const rfc9449 =
    "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZ" ++
    "OXpDa0RscEJoRjQyVVFVZldWQVdCRnMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JEQSIs" ++
    "ImNydiI6IlAtMjU2In19.eyJqdGkiOiJlMWozVl9iS2ljOC1MQUVCIiwiaHRtIjoiR0VUIiwiaHR1IjoiaHR0cHM6Ly9yZXNvdXJ" ++
    "jZS5leGFtcGxlLm9yZy9wcm90ZWN0ZWRyZXNvdXJjZSIsImlhdCI6MTU2MjI2MjYxOCwiYXRoIjoiZlVIeU8ycjJaM0RaNTNFc05" ++
    "yV0JiMHhXWG9hTnk1OUlpS0NBcWtzbVFFbyJ9.2oW9RP35yRqzhrtNP86L-Ey71EOptxRimPPToA1plemAgR6pxHF8y6-yqyVnmc" ++
    "w6Fy1dqd-jfxSYoMxhAJpLjA";
// RFC 7638 §3.1.
pub const rfc7638_n =
    "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjB" ++
    "ZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8" ++
    "KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_" ++
    "xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
// Made with Python's cryptography.
pub const ps256_jkt =
    "cmjWsFNuxY53MdX7ho9DXCkbBbBwEQUs3r9-FV1jD2k";
pub const ps256_proof =
    "eyJ0eXAiOiAiZHBvcCtqd3QiLCAiYWxnIjogIlBTMjU2IiwgImp3ayI6IHsia3R5IjogIlJTQSIsICJuIjogImtxbzJxT0Z0R3E1" ++
    "V3JnVWNiZ05aelJ3ckdpZ0RHb2xzb2ZOclYyVU1wZjdaWXpqaDJjM0RwMGRfM1AwRDhVREJJc1JfZExUVUYweEtMSmRwM0FZd2lF" ++
    "Y0ZXLXVpV1dUNkdHeUFWbUJaLVBlNkw0LVJ4bDVwckI1eEhEOVh1c1h0eHFyNGRqZUYwVlNQQlNIUnZqbTZma1dOYTBtSlVVcVY1" ++
    "UTd0bnJlQXoxS2YtSmZTNWoxajRJTTVoWGItRnBLbkdJb2JZeWNOazd4SGZWcDRmSGh4Ry01bG9kUkhzYUJ3S3loSHducGJ3WWNy" ++
    "MFlfaTg0UV9qSVdmdDBmVW9QemxhQlVRZlg5YVJCNVpja1BNMHFSa3Z3M2p5bnZnM09tcmpXaW5adzFvSWFDdDZwYTZId2hCVU5W" ++
    "U21haFNOVzNlM0NxdW1uMlo4bndEUU1HTHRUUVZwdyIsICJlIjogIkFRQUIifX0.eyJqdGkiOiAiLTEiLCAiaHRtIjogIkdFVCIs" ++
    "ICJodHUiOiAiaHR0cHM6Ly9jZG4udGVzdC9hL2IiLCAiaWF0IjogMTcwMDAwMDAwMCwgImF0aCI6ICI3cnFlSkd2SVJ6aG1SeTRP" ++
    "N3RhQjZJTkdWSXZaQlhWcW5vQlNxYnBVcmQ0In0.a9p8TG40XnMU7M4RFis8pViqc0uwVoiLm9ujepZTieiy4jYCEuVF2BEN_LiN" ++
    "YCE-rFbtyp-Pl0372b5xeRX5H4ayrGpp6l4YncrXG6ymthZh0Rf1EJKPCegKz9h2rlr8M69wKpvZR6NR8S2G9OoLUfpqlOduXE0u" ++
    "BCS_cLRobVm1CT5mXTe27QyqcwmkzoR1uSwnc8XC0lRcu2I3WZa_zy8dVAoxzH7bXXeBk7Ckj-2TvdRWBpnnZIc4XEN9Svo8VcAo" ++
    "RUCp5LdyaimseSjHiDjpcCwCq6pzOyYMQGR8IIeRj6mdJ72GNk8IJy4iBPRxpkyCQjHcL8Ae6mUUu-gqGA";
