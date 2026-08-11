#Requires AutoHotkey v2.1-alpha.13
#SingleInstance Force

SetWorkingDir(A_ScriptDir)

OnMessage(0x102, OnWMChar)

State := Map()
State["Method"] := "XOR"
State["AESMode"] := "GCM"
State["HashMethod"] := "SHA-256"
State["MasterPassword"] := ""
State["KeysHash"] := ""
State["KeyHistory"] := []
State["CurrentKey"] := ""
State["Salt"] := ""
State["Theme"] := Map()
State["EnterOverride"] := false
State["PrivateSend"] := false
State["AssumeToken"] := true
State["TokenLength"] := 10
State["Initializing"] := true
State["Syncing"] := false
State["InputSource"] := "Text"
State["PBKDF2Iterations"] := 100000
State["UseSecureToken"] := false

textColor := ""

Ctrls := Map()
Paths := Map()
Paths["Theme"] := A_ScriptDir "\theme.cfg"
Paths["Keys"] := A_ScriptDir "\keys.txt"

OnWMChar(wParam, lParam, msg, hwnd) {
    if wParam = 0x7F {
        for name, ctrl in Ctrls {
            if InStr(name, "Edit_") && ctrl.Hwnd = hwnd {
                Send("^+{Left}{Del}")
                return 0
            }
        }
    }
}

Theme_Load(path) {
    global textColor
    theme := Map()
    theme["bgColor"] := "0x121212"
    theme["surfaceColor"] := "0x1E1E1E"
    theme["accentColor"] := "0x03DAC6"
    theme["textColor"] := "0xE0E0E0"
    theme["inputBg"] := "0x000000"
    theme["fontFace"] := "Consolas"
    theme["fontSize"] := "10"
    if FileExist(path) {
        Loop Read, path {
            line := Trim(A_LoopReadLine)
            if (line = "" || SubStr(line, 1, 1) = ";")
                continue
            pos := InStr(line, "=")
            if pos {
                key := Trim(SubStr(line, 1, pos - 1))
                val := Trim(SubStr(line, pos + 1))
                theme[key] := val
            }
        }
        textColor := String(theme["textColor"])
    } else {
        Theme_SaveDefaults(path, theme)
    }
    return theme
}

Theme_SaveDefaults(path, theme) {
    s := ""
    for k, v in theme
        s .= k "=" v "`n"
    Try FileDelete(path)
    FileAppend(s, path)
}

Theme_Apply(guiObj, theme) {
    guiObj.BackColor := theme["bgColor"]
    for name, ctrl in Ctrls {
        if InStr(name, "UD_")
            continue
        if InStr(name, "Tab_")
            continue
        try ctrl.SetFont("c" theme["textColor"])
        if InStr(name, "Edit_") {
            bg := theme["inputBg"]
            if SubStr(bg, 1, 2) = "0x"
                bg := SubStr(bg, 3)
            ctrl.Opt("+Background" bg)
        }
    }
}

TextToBuf(text) {
    len := StrPut(text, "UTF-16")
    buf := Buffer(len)
    StrPut(text, buf, "UTF-16")
    return buf
}

BufToText(buf) {
    return StrGet(buf, "UTF-16")
}

BufToHex(buf) {
    hex := ""
    ptr := buf.Ptr
    Loop buf.Size {
        b := NumGet(ptr + A_Index - 1, "UChar")
        hex .= Format("{:02X}", b)
    }
    return hex
}

BufToBin(buf) {
    hex := ""
    ptr := buf.Ptr
    Loop buf.Size {
        b := NumGet(ptr + A_Index - 1, "UChar")
        hex .= Format("{:02X} ", b)
    }
    return Trim(hex)
}

HexToBuf(hex) {
    hex := StrReplace(hex, " ")
    hex := StrReplace(hex, "`n")
    hex := StrReplace(hex, "`r")
    len := StrLen(hex) // 2
    buf := Buffer(len)
    Loop len {
        b := Integer("0x" SubStr(hex, (A_Index - 1) * 2 + 1, 2))
        NumPut("UChar", b, buf, A_Index - 1)
    }
    return buf
}

IntToBuf(val) {
    buf := Buffer(4)
    NumPut("UInt", val, buf, 0)
    return buf
}

SyncInputs(source) {
    if State["Syncing"]
        return
    State["Syncing"] := true
    State["InputSource"] := source
    if source = "Text" {
        text := Ctrls["Edit_InText"].Value
        buf := TextToBuf(text)
        Ctrls["Edit_InBin"].Value := BufToBin(buf)
        Ctrls["Edit_InHex"].Value := BufToHex(buf)
        State["InputBuffer"] := buf
    } else if source = "Bin" {
        hex := Ctrls["Edit_InBin"].Value
        buf := HexToBuf(hex)
        Ctrls["Edit_InText"].Value := BufToText(buf)
        Ctrls["Edit_InHex"].Value := BufToHex(buf)
        State["InputBuffer"] := buf
    } else if source = "Hex" {
        hex := Ctrls["Edit_InHex"].Value
        buf := HexToBuf(hex)
        Ctrls["Edit_InText"].Value := BufToText(buf)
        Ctrls["Edit_InBin"].Value := BufToBin(buf)
        State["InputBuffer"] := buf
    }
    State["Syncing"] := false
}

SyncOutputs(buf) {
    State["Syncing"] := true
    Ctrls["Edit_OutText"].Value := BufToText(buf)
    Ctrls["Edit_OutBin"].Value := BufToBin(buf)
    Ctrls["Edit_OutHex"].Value := BufToHex(buf)
    State["OutputBuffer"] := buf
    State["Syncing"] := false
}

XOR_Encrypt(plainBuf, key) {
    out := Buffer(plainBuf.Size)
    keyBuf := Buffer(StrPut(key, "UTF-8"))
    StrPut(key, keyBuf, "UTF-8")
    klen := keyBuf.Size - 1
    if klen < 1
        return out
    Loop plainBuf.Size {
        pb := NumGet(plainBuf, A_Index - 1, "UChar")
        kb := NumGet(keyBuf, Mod(A_Index - 1, klen), "UChar")
        NumPut("UChar", pb ^ kb, out, A_Index - 1)
    }
    return out
}

XOR_Decrypt(cipherBuf, key) {
    return XOR_Encrypt(cipherBuf, key)
}

XOR_EncryptChunk(plainBuf, key, offset) {
    out := Buffer(plainBuf.Size)
    keyBuf := Buffer(StrPut(key, "UTF-8"))
    StrPut(key, keyBuf, "UTF-8")
    klen := keyBuf.Size - 1
    if klen < 1
        return out
    Loop plainBuf.Size {
        pb := NumGet(plainBuf, A_Index - 1, "UChar")
        kb := NumGet(keyBuf, Mod(offset + A_Index - 1, klen), "UChar")
        NumPut("UChar", pb ^ kb, out, A_Index - 1)
    }
    return out
}

GenRandomBytes(len) {
    buf := Buffer(len, 0)
    DllCall("bcrypt\BCryptGenRandom", "Ptr", 0, "Ptr", buf.Ptr, "UInt", len, "UInt", 2)
    return buf
}

Hash_BCrypt(dataBuf, algName) {
    hAlg := 0
    DllCall("bcrypt\BCryptOpenAlgorithmProvider", "Ptr*", &hAlg, "WStr", algName, "Ptr", 0, "UInt", 0)
    
    hashLen := 0
    cbResult := 0
    DllCall("bcrypt\BCryptGetProperty", "Ptr", hAlg, "WStr", "HashDigestLength", "UInt*", &hashLen, "UInt", 4, "UInt*", &cbResult, "UInt", 0)
    
    objLen := 0
    DllCall("bcrypt\BCryptGetProperty", "Ptr", hAlg, "WStr", "ObjectLength", "UInt*", &objLen, "UInt", 4, "UInt*", &cbResult, "UInt", 0)
    
    hashObj := Buffer(objLen, 0)
    hHash := 0
    DllCall("bcrypt\BCryptCreateHash", "Ptr", hAlg, "Ptr*", &hHash, "Ptr", hashObj.Ptr, "UInt", objLen, "Ptr", 0, "UInt", 0, "UInt", 0)
    
    DllCall("bcrypt\BCryptHashData", "Ptr", hHash, "Ptr", dataBuf.Ptr, "UInt", dataBuf.Size, "UInt", 0)
    
    hashBuf := Buffer(hashLen, 0)
    DllCall("bcrypt\BCryptFinishHash", "Ptr", hHash, "Ptr", hashBuf.Ptr, "UInt", hashLen, "UInt", 0)
    
    DllCall("bcrypt\BCryptDestroyHash", "Ptr", hHash)
    DllCall("bcrypt\BCryptCloseAlgorithmProvider", "Ptr", hAlg, "UInt", 0)
    return hashBuf
}

PBKDF2_DeriveKey(password, saltBuf, iterations, keyLen, algName) {
    hAlg := 0
    DllCall("bcrypt\BCryptOpenAlgorithmProvider", "Ptr*", &hAlg, "WStr", algName, "Ptr", 0, "UInt", 0x00000008)
    
    passBuf := Buffer(StrPut(password, "UTF-8") - 1)
    StrPut(password, passBuf, StrLen(password), "UTF-8")
    
    outBuf := Buffer(keyLen, 0)
    
    ntStatus := DllCall("bcrypt\BCryptDeriveKeyPBKDF2", 
        "Ptr", hAlg, 
        "Ptr", passBuf.Ptr, "UInt", passBuf.Size, 
        "Ptr", saltBuf.Ptr, "UInt", saltBuf.Size, 
        "UInt64", iterations, 
        "Ptr", outBuf.Ptr, "UInt", keyLen, 
        "UInt", 0)
        
    DllCall("bcrypt\BCryptCloseAlgorithmProvider", "Ptr", hAlg, "UInt", 0)
    
    if ntStatus != 0 {
        MsgBox("PBKDF2 derivation failed. NTSTATUS: " Format("0x{:08X}", ntStatus), "Error")
        return Buffer(0)
    }
    return outBuf
}

GenSecureKey() {
    return BufToHex(GenRandomBytes(32))
}

AES_GCM_Encrypt(plainBuf, keyBuf, ivBuf) {
    hAlg := 0
    DllCall("bcrypt\BCryptOpenAlgorithmProvider", "Ptr*", &hAlg, "WStr", "AES", "Ptr", 0, "UInt", 0)
    DllCall("bcrypt\BCryptSetProperty", "Ptr", hAlg, "WStr", "ChainingMode", "WStr", "ChainingModeGCM", "UInt", 34, "UInt", 0)

    objLen := 0, cbResult := 0
    DllCall("bcrypt\BCryptGetProperty", "Ptr", hAlg, "WStr", "ObjectLength", "UInt*", &objLen, "UInt", 4, "UInt*", &cbResult, "UInt", 0)
    keyObj := Buffer(objLen)
    hKey := 0
    DllCall("bcrypt\BCryptGenerateSymmetricKey", "Ptr", hAlg, "Ptr*", &hKey, "Ptr", keyObj.Ptr, "UInt", objLen, "Ptr", keyBuf.Ptr, "UInt", keyBuf.Size, "UInt", 0)

    tagLen := 16
    tagBuf := Buffer(tagLen, 0)

    infoSize := (A_PtrSize = 8) ? 88 : 64
    authInfo := Buffer(infoSize, 0)
    NumPut("UInt", infoSize,       authInfo, 0)
    NumPut("UInt", 1,              authInfo, 4)
    NumPut("Ptr",  ivBuf.Ptr,      authInfo, 8)
    NumPut("UInt", ivBuf.Size,     authInfo, 16)
    NumPut("Ptr",  0,              authInfo, 24)
    NumPut("UInt", 0,              authInfo, 32)
    NumPut("Ptr",  tagBuf.Ptr,     authInfo, 40)
    NumPut("UInt", tagLen,         authInfo, 48)

    out := Buffer(plainBuf.Size, 0)
    cbCrypt := 0
    ntStatus := DllCall("bcrypt\BCryptEncrypt",
        "Ptr", hKey,
        "Ptr", plainBuf.Ptr, "UInt", plainBuf.Size,
        "Ptr", authInfo.Ptr,
        "Ptr", 0, "UInt", 0,
        "Ptr", out.Ptr, "UInt", out.Size,
        "UInt*", &cbCrypt, "UInt", 0)

    DllCall("bcrypt\BCryptDestroyKey", "Ptr", hKey)
    DllCall("bcrypt\BCryptCloseAlgorithmProvider", "Ptr", hAlg, "UInt", 0)

    if ntStatus != 0 {
        MsgBox("AES-GCM encryption failed. NTSTATUS: " Format("0x{:08X}", ntStatus), "Error")
        return Buffer(0)
    }

    result := Buffer(cbCrypt + tagLen, 0)
    DllCall("RtlMoveMemory", "Ptr", result.Ptr,             "Ptr", out.Ptr,    "UPtr", cbCrypt)
    DllCall("RtlMoveMemory", "Ptr", result.Ptr + cbCrypt,   "Ptr", tagBuf.Ptr, "UPtr", tagLen)
    return result
}

AES_GCM_Decrypt(cipherBuf, keyBuf, ivBuf) {
    tagLen := 16
    if cipherBuf.Size < tagLen {
        MsgBox("Buffer smaller than tag length!", "Error")
        return Buffer(0)
    }

    dataLen := cipherBuf.Size - tagLen
    dataBuf := Buffer(dataLen, 0)
    DllCall("RtlMoveMemory", "Ptr", dataBuf.Ptr, "Ptr", cipherBuf.Ptr, "UPtr", dataLen)
    tagBuf := Buffer(tagLen, 0)
    DllCall("RtlMoveMemory", "Ptr", tagBuf.Ptr, "Ptr", cipherBuf.Ptr + dataLen, "UPtr", tagLen)

    hAlg := 0
    DllCall("bcrypt\BCryptOpenAlgorithmProvider", "Ptr*", &hAlg, "WStr", "AES", "Ptr", 0, "UInt", 0)
    DllCall("bcrypt\BCryptSetProperty", "Ptr", hAlg, "WStr", "ChainingMode", "WStr", "ChainingModeGCM", "UInt", 34, "UInt", 0)

    objLen := 0, cbResult := 0
    DllCall("bcrypt\BCryptGetProperty", "Ptr", hAlg, "WStr", "ObjectLength", "UInt*", &objLen, "UInt", 4, "UInt*", &cbResult, "UInt", 0)
    keyObj := Buffer(objLen)
    hKey := 0
    DllCall("bcrypt\BCryptGenerateSymmetricKey", "Ptr", hAlg, "Ptr*", &hKey, "Ptr", keyObj.Ptr, "UInt", objLen, "Ptr", keyBuf.Ptr, "UInt", keyBuf.Size, "UInt", 0)

    infoSize := (A_PtrSize = 8) ? 88 : 64
    authInfo := Buffer(infoSize, 0)
    NumPut("UInt", infoSize,       authInfo, 0)
    NumPut("UInt", 1,              authInfo, 4)
    NumPut("Ptr",  ivBuf.Ptr,      authInfo, 8)
    NumPut("UInt", ivBuf.Size,     authInfo, 16)
    NumPut("Ptr",  0,              authInfo, 24)
    NumPut("UInt", 0,              authInfo, 32)
    NumPut("Ptr",  tagBuf.Ptr,     authInfo, 40)
    NumPut("UInt", tagLen,         authInfo, 48)

    out := Buffer(dataBuf.Size, 0)
    cbCrypt := 0
    ntStatus := DllCall("bcrypt\BCryptDecrypt",
        "Ptr", hKey,
        "Ptr", dataBuf.Ptr, "UInt", dataBuf.Size,
        "Ptr", authInfo.Ptr,
        "Ptr", 0, "UInt", 0,
        "Ptr", out.Ptr, "UInt", out.Size,
        "UInt*", &cbCrypt, "UInt", 0)

    DllCall("bcrypt\BCryptDestroyKey", "Ptr", hKey)
    DllCall("bcrypt\BCryptCloseAlgorithmProvider", "Ptr", hAlg, "UInt", 0)

    if ntStatus != 0 {
        MsgBox("AES-GCM authentication failed. NTSTATUS: " Format("0x{:08X}", ntStatus), "Error")
        return Buffer(0)
    }

    result := Buffer(cbCrypt, 0)
    DllCall("RtlMoveMemory", "Ptr", result.Ptr, "Ptr", out.Ptr, "UPtr", cbCrypt)
    return result
}

IncrementCounter(counter) {
    i := 15
    while i >= 0 {
        b := NumGet(counter, i, "UChar")
        b += 1
        NumPut("UChar", b & 0xFF, counter, i)
        if b <= 0xFF
            break
        i -= 1
    }
}

AES_CTR_Crypt(buf, keyBuf, ivBuf) {
    hAlg := 0
    DllCall("bcrypt\BCryptOpenAlgorithmProvider", "Ptr*", &hAlg, "WStr", "AES", "Ptr", 0, "UInt", 0)
    chainMode := "ChainingModeECB"
    DllCall("bcrypt\BCryptSetProperty", "Ptr", hAlg, "WStr", "ChainingMode", "WStr", chainMode, "UInt", 36, "UInt", 0)
    objLen := 0
    cbResult := 0
    DllCall("bcrypt\BCryptGetProperty", "Ptr", hAlg, "WStr", "ObjectLength", "UInt*", &objLen, "UInt", 4, "UInt*", &cbResult, "UInt", 0)
    keyObj := Buffer(objLen)
    hKey := 0
    DllCall("bcrypt\BCryptGenerateSymmetricKey", "Ptr", hAlg, "Ptr*", &hKey, "Ptr", keyObj.Ptr, "UInt", objLen, "Ptr", keyBuf.Ptr, "UInt", keyBuf.Size, "UInt", 0)
    blockSize := 16
    out := Buffer(buf.Size)
    counter := Buffer(16)
    DllCall("RtlMoveMemory", "Ptr", counter.Ptr, "Ptr", ivBuf.Ptr, "UPtr", ivBuf.Size)
    keystream := Buffer(16)
    cbCrypt := 0
    offset := 0
    while offset < buf.Size {
        thisBlock := Min(blockSize, buf.Size - offset)
        DllCall("bcrypt\BCryptEncrypt", "Ptr", hKey, "Ptr", counter.Ptr, "UInt", 16, "Ptr", 0, "Ptr", 0, "UInt", 0, "Ptr", keystream.Ptr, "UInt", 16, "UInt*", &cbCrypt, "UInt", 0)
        Loop thisBlock {
            pb := NumGet(buf, offset + A_Index - 1, "UChar")
            kb := NumGet(keystream, A_Index - 1, "UChar")
            NumPut("UChar", pb ^ kb, out, offset + A_Index - 1)
        }
        offset += thisBlock
        if offset < buf.Size
            IncrementCounter(counter)
    }
    DllCall("bcrypt\BCryptDestroyKey", "Ptr", hKey)
    DllCall("bcrypt\BCryptCloseAlgorithmProvider", "Ptr", hAlg, "UInt", 0)
    return out
}

AES_CTR_CryptChunk(buf, keyBuf, counter) {
    hAlg := 0
    DllCall("bcrypt\BCryptOpenAlgorithmProvider", "Ptr*", &hAlg, "WStr", "AES", "Ptr", 0, "UInt", 0)
    DllCall("bcrypt\BCryptSetProperty", "Ptr", hAlg, "WStr", "ChainingMode", "WStr", "ChainingModeECB", "UInt", 36, "UInt", 0)
    objLen := 0
    cbResult := 0
    DllCall("bcrypt\BCryptGetProperty", "Ptr", hAlg, "WStr", "ObjectLength", "UInt*", &objLen, "UInt", 4, "UInt*", &cbResult, "UInt", 0)
    keyObj := Buffer(objLen)
    hKey := 0
    DllCall("bcrypt\BCryptGenerateSymmetricKey", "Ptr", hAlg, "Ptr*", &hKey, "Ptr", keyObj.Ptr, "UInt", objLen, "Ptr", keyBuf.Ptr, "UInt", keyBuf.Size, "UInt", 0)
    blockSize := 16
    out := Buffer(buf.Size)
    keystream := Buffer(16)
    cbCrypt := 0
    offset := 0
    while offset < buf.Size {
        thisBlock := Min(blockSize, buf.Size - offset)
        DllCall("bcrypt\BCryptEncrypt", "Ptr", hKey, "Ptr", counter.Ptr, "UInt", 16, "Ptr", 0, "Ptr", 0, "UInt", 0, "Ptr", keystream.Ptr, "UInt", 16, "UInt*", &cbCrypt, "UInt", 0)
        Loop thisBlock {
            pb := NumGet(buf, offset + A_Index - 1, "UChar")
            kb := NumGet(keystream, A_Index - 1, "UChar")
            NumPut("UChar", pb ^ kb, out, offset + A_Index - 1)
        }
        offset += thisBlock
        if offset < buf.Size
            IncrementCounter(counter)
    }
    DllCall("bcrypt\BCryptDestroyKey", "Ptr", hKey)
    DllCall("bcrypt\BCryptCloseAlgorithmProvider", "Ptr", hAlg, "UInt", 0)
    return out
}

NormalizeKey(key) {
    cleanKey := RegExReplace(key, "[^0-9A-Fa-f]")
    if StrLen(cleanKey) = 64 {
        return HexToBuf(cleanKey)
    }
    saltBuf := Hash_BCrypt(TextToBuf(key), "SHA256")
    return PBKDF2_DeriveKey(key, saltBuf, State["PBKDF2Iterations"], 32, "SHA256")
}

Storage_DeriveKey(password) {
    buf := TextToBuf(password)
    return Hash_BCrypt(buf, "SHA256")
}

Storage_Encrypt(plainKey, masterKey) {
    iv := GenRandomBytes(16)
    counter := Buffer(16)
    DllCall("RtlMoveMemory", "Ptr", counter.Ptr, "Ptr", iv.Ptr, "UPtr", 16)
    plainBuf := TextToBuf(plainKey)
    out := Buffer(plainBuf.Size)
    hAlg := 0
    DllCall("bcrypt\BCryptOpenAlgorithmProvider", "Ptr*", &hAlg, "WStr", "AES", "Ptr", 0, "UInt", 0)
    chainMode := "ChainingModeECB"
    DllCall("bcrypt\BCryptSetProperty", "Ptr", hAlg, "WStr", "ChainingMode", "WStr", chainMode, "UInt", 36, "UInt", 0)
    objLen := 0
    cbResult := 0
    DllCall("bcrypt\BCryptGetProperty", "Ptr", hAlg, "WStr", "ObjectLength", "UInt*", &objLen, "UInt", 4, "UInt*", &cbResult, "UInt", 0)
    keyObj := Buffer(objLen)
    hKey := 0
    DllCall("bcrypt\BCryptGenerateSymmetricKey", "Ptr", hAlg, "Ptr*", &hKey, "Ptr", keyObj.Ptr, "UInt", objLen, "Ptr", masterKey.Ptr, "UInt", masterKey.Size, "UInt", 0)
    keystream := Buffer(16)
    cbCrypt := 0
    offset := 0
    while offset < plainBuf.Size {
        thisBlock := Min(16, plainBuf.Size - offset)
        DllCall("bcrypt\BCryptEncrypt", "Ptr", hKey, "Ptr", counter.Ptr, "UInt", 16, "Ptr", 0, "Ptr", 0, "UInt", 0, "Ptr", keystream.Ptr, "UInt", 16, "UInt*", &cbCrypt, "UInt", 0)
        Loop thisBlock {
            pb := NumGet(plainBuf, offset + A_Index - 1, "UChar")
            kb := NumGet(keystream, A_Index - 1, "UChar")
            NumPut("UChar", pb ^ kb, out, offset + A_Index - 1)
        }
        offset += thisBlock
        if offset < plainBuf.Size
            IncrementCounter(counter)
    }
    DllCall("bcrypt\BCryptDestroyKey", "Ptr", hKey)
    DllCall("bcrypt\BCryptCloseAlgorithmProvider", "Ptr", hAlg, "UInt", 0)
    ivHex := BufToHex(iv)
    outHex := BufToHex(out)
    return ivHex " " outHex
}

Storage_Decrypt(cipherHex, masterKey) {
    parts := StrSplit(cipherHex, " ")
    if parts.Length != 2 {
        MsgBox("Invalid storage format!", "Error")
        return ""
    }
    iv := HexToBuf(parts[1])
    cipher := HexToBuf(parts[2])
    counter := Buffer(16)
    DllCall("RtlMoveMemory", "Ptr", counter.Ptr, "Ptr", iv.Ptr, "UPtr", 16)
    out := Buffer(cipher.Size)
    hAlg := 0
    DllCall("bcrypt\BCryptOpenAlgorithmProvider", "Ptr*", &hAlg, "WStr", "AES", "Ptr", 0, "UInt", 0)
    chainMode := "ChainingModeECB"
    DllCall("bcrypt\BCryptSetProperty", "Ptr", hAlg, "WStr", "ChainingMode", "WStr", chainMode, "UInt", 36, "UInt", 0)
    objLen := 0
    cbResult := 0
    DllCall("bcrypt\BCryptGetProperty", "Ptr", hAlg, "WStr", "ObjectLength", "UInt*", &objLen, "UInt", 4, "UInt*", &cbResult, "UInt", 0)
    keyObj := Buffer(objLen)
    hKey := 0
    DllCall("bcrypt\BCryptGenerateSymmetricKey", "Ptr", hAlg, "Ptr*", &hKey, "Ptr", keyObj.Ptr, "UInt", objLen, "Ptr", masterKey.Ptr, "UInt", masterKey.Size, "UInt", 0)
    keystream := Buffer(16)
    cbCrypt := 0
    offset := 0
    while offset < cipher.Size {
        thisBlock := Min(16, cipher.Size - offset)
        DllCall("bcrypt\BCryptEncrypt", "Ptr", hKey, "Ptr", counter.Ptr, "UInt", 16, "Ptr", 0, "Ptr", 0, "UInt", 0, "Ptr", keystream.Ptr, "UInt", 16, "UInt*", &cbCrypt, "UInt", 0)
        Loop thisBlock {
            cb := NumGet(cipher, offset + A_Index - 1, "UChar")
            kb := NumGet(keystream, A_Index - 1, "UChar")
            NumPut("UChar", cb ^ kb, out, offset + A_Index - 1)
        }
        offset += thisBlock
        if offset < cipher.Size
            IncrementCounter(counter)
    }
    DllCall("bcrypt\BCryptDestroyKey", "Ptr", hKey)
    DllCall("bcrypt\BCryptCloseAlgorithmProvider", "Ptr", hAlg, "UInt", 0)
    return BufToText(out)
}

InitKeyStore() {
    path := Paths["Keys"]
    if !FileExist(path) {
        result := MsgBox("Store keys securely? Requires master password.", "Key Storage", "YesNo")
        if result = "Yes" {
            pwd := InputBox("Enter master password:", "Master Password", "Password")
            if pwd.Result = "OK" {
                State["MasterPassword"] := pwd.Value
                hashBuf := Hash_BCrypt(TextToBuf(pwd.Value), "SHA256")
                hashHex := BufToHex(hashBuf)
                hashHex := StrReplace(hashHex, " ")
                FileAppend(hashHex "`n", path)
                return true
            }
        }
        return false
    }
    storedHash := ""
    Loop Read, path {
        if A_Index = 1 {
            storedHash := Trim(A_LoopReadLine)
            break
        }
    }
    pwd := InputBox("Enter master password to unlock keys:", "Authentication", "Password")
    if pwd.Result != "OK" {
        State["KeyHistory"] := []
        return false
    }
    hashBuf := Hash_BCrypt(TextToBuf(pwd.Value), "SHA256")
    hashHex := BufToHex(hashBuf)
    hashHex := StrReplace(hashHex, " ")
    if hashHex != storedHash {
        MsgBox("Incorrect password. Please try again.", "Error")
        State["KeyHistory"] := []
        return false
    }
    State["MasterPassword"] := pwd.Value
    masterKey := Storage_DeriveKey(pwd.Value)
    history := []
    Loop Read, path {
        if A_Index = 1
            continue
        line := Trim(A_LoopReadLine)
        if line = ""
            continue
        parts := StrSplit(line, "|")
        if parts.Length >= 2 {
            try {
                decrypted := Storage_Decrypt(parts[2], masterKey)
                if decrypted != ""
                    history.Push(decrypted)
            }
        }
    }
    State["KeyHistory"] := history
    return true
}

SaveKeys() {
    path := Paths["Keys"]
    masterKey := Storage_DeriveKey(State["MasterPassword"])
    hashBuf := Hash_BCrypt(TextToBuf(State["MasterPassword"]), "SHA256")
    hashHex := BufToHex(hashBuf)
    hashHex := StrReplace(hashHex, " ")
    s := hashHex "`n"
    for key in State["KeyHistory"] {
        enc := Storage_Encrypt(key, masterKey)
        s .= A_Now "|" enc "|`n"
    }
    FileDelete(path)
    FileAppend(s, path)
}

RefreshHistoryDDL() {
    items := []
    for key in State["KeyHistory"] {
        display := SubStr(key, 1, 30)
        items.Push(display)
    }
    Ctrls["DDL_History"].Delete()
    if items.Length > 0 {
        Ctrls["DDL_History"].Add(items)
        Ctrls["DDL_History"].Choose(1)
    }
    
    if Ctrls.Has("DDL_EncFileHistory") {
        Ctrls["DDL_EncFileHistory"].Delete()
        if items.Length > 0 {
            Ctrls["DDL_EncFileHistory"].Add(items)
            Ctrls["DDL_EncFileHistory"].Choose(1)
        }
    }
    if Ctrls.Has("DDL_DecFileHistory") {
        Ctrls["DDL_DecFileHistory"].Delete()
        if items.Length > 0 {
            Ctrls["DDL_DecFileHistory"].Add(items)
            Ctrls["DDL_DecFileHistory"].Choose(1)
        }
    }
}

AddKeyToHistory(key) {
    if key = ""
        return
    for existing in State["KeyHistory"] {
        if existing = key
            return
    }
    State["KeyHistory"].Push(key)
    RefreshHistoryDDL()
}

GenerateToken() {
    chars := "!#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
    token := ""
    len := State["TokenLength"]
    Loop len {
        r := Random(1, StrLen(chars))
        token .= SubStr(chars, r, 1)
    }
    return token
}

BuildGui() {
    global textColor
    g := Gui()
    g.Opt("-Resize +MinSize900x700")
    g.Title := "AutoCrypt"
    g.SetFont("s" State["Theme"]["fontSize"], State["Theme"]["fontFace"])
    g.BackColor := State["Theme"]["bgColor"]
    
    Ctrls["Tab_Main"] := g.Add("Tab3", "x10 y10 w860 h660 c" textColor, ["Text Encryptor", "Key Generator", "Encrypt File", "Decrypt File"])
    Ctrls["Tab_Main"].OnEvent("Change", Tab_Change)
    
    ; --- Tab 1: Text Encryptor ---
    Ctrls["Tab_Main"].UseTab("Text Encryptor")
    Ctrls["Text_Method"] := g.Add("Text", "x30 y50", "Method:")
    Ctrls["DDL_Method"] := g.Add("DropDownList", "x90 y48 w100 Choose1", ["XOR", "AES-256"])
    Ctrls["DDL_Method"].OnEvent("Change", Method_Change)
    Ctrls["Text_AESMode"] := g.Add("Text", "x210 y50", "AES Mode:")
    Ctrls["DDL_AESMode"] := g.Add("DropDownList", "x280 y48 w100 Choose1", ["GCM", "CTR"])
    Ctrls["DDL_AESMode"].Enabled := false
    yStart := 80
    Ctrls["Text_Input"] := g.Add("Text", "x30 y" yStart, "INPUT")
    Ctrls["Text_Output"] := g.Add("Text", "x460 y" yStart, "OUTPUT")
    Ctrls["Text_InRaw"] := g.Add("Text", "x30 y" (yStart + 20), "Raw Text")
    Ctrls["Edit_InText"] := g.Add("Edit", "x30 y" (yStart + 40) " w400 h100 Multi")
    Ctrls["Edit_InText"].OnEvent("Change", InText_Change)
    Ctrls["Text_OutRaw"] := g.Add("Text", "x460 y" (yStart + 20), "Raw Text")
    Ctrls["Edit_OutText"] := g.Add("Edit", "x460 y" (yStart + 40) " w400 h100 Multi ReadOnly")
    Ctrls["Text_InBin"] := g.Add("Text", "x30 y" (yStart + 150), "Binary")
    Ctrls["Edit_InBin"] := g.Add("Edit", "x30 y" (yStart + 170) " w400 h100 Multi")
    Ctrls["Edit_InBin"].OnEvent("Change", InBin_Change)
    Ctrls["Text_OutBin"] := g.Add("Text", "x460 y" (yStart + 150), "Binary")
    Ctrls["Edit_OutBin"] := g.Add("Edit", "x460 y" (yStart + 170) " w400 h100 Multi ReadOnly")
    Ctrls["Text_InHex"] := g.Add("Text", "x30 y" (yStart + 280), "Hexadecimal")
    Ctrls["Edit_InHex"] := g.Add("Edit", "x30 y" (yStart + 300) " w400 h100 Multi")
    Ctrls["Edit_InHex"].OnEvent("Change", InHex_Change)
    Ctrls["Text_OutHex"] := g.Add("Text", "x460 y" (yStart + 280), "Hexadecimal")
    Ctrls["Edit_OutHex"] := g.Add("Edit", "x460 y" (yStart + 300) " w400 h100 Multi ReadOnly")
    btnY := yStart + 420
    Ctrls["Btn_Encrypt"] := g.Add("Button", "x30 y" btnY " w140", "Encrypt")
    Ctrls["Btn_Encrypt"].OnEvent("Click", Btn_Encrypt_Click)
    Ctrls["Btn_Decrypt"] := g.Add("Button", "x180 y" btnY " w140", "Decrypt")
    Ctrls["Btn_Decrypt"].OnEvent("Click", Btn_Decrypt_Click)
    Ctrls["Btn_Swap"] := g.Add("Button", "x330 y" btnY " w130", "Swap I/O")
    Ctrls["Btn_Swap"].OnEvent("Click", Btn_Swap_Click)
    Ctrls["Btn_ClearFields"] := g.Add("Button", "x470 y" btnY " w130", "Clear Fields")
    Ctrls["Btn_ClearFields"].OnEvent("Click", Btn_ClearFields_Click)
    keyY := btnY + 50
    Ctrls["Text_Key"] := g.Add("Text", "x30 y" keyY, "Key:")
    Ctrls["Edit_Key"] := g.Add("Edit", "x70 y" (keyY - 4) " w310 h28")
    Ctrls["DDL_History"] := g.Add("DropDownList", "x400 y" (keyY - 4) " w180", [""])
    Ctrls["DDL_History"].OnEvent("Change", DDL_History_Change)
    Ctrls["Btn_CopyKey"] := g.Add("Button", "x590 y" (keyY - 4) " w90", "Copy")
    Ctrls["Btn_CopyKey"].OnEvent("Click", Btn_CopyKey_Click)
    Ctrls["Btn_ClearKey"] := g.Add("Button", "x690 y" (keyY - 4) " w90", "Clear")
    Ctrls["Btn_ClearKey"].OnEvent("Click", Btn_ClearKey_Click)
    optY := keyY + 40
    Ctrls["Chk_EnterOverride"] := g.Add("Checkbox", "x30 y" optY, "")
    Ctrls["Chk_EnterOverride"].OnEvent("Click", Chk_EnterOverride_Click)
    Ctrls["Text_EnterOverride"] := g.Add("Text", "x60 y" optY, "Enable Enter key Override (copy>encrypt>paste)")
    Ctrls["Chk_PrivateSend"] := g.Add("Checkbox", "x30 y" (optY + 25), "")
    Ctrls["Chk_PrivateSend"].OnEvent("Click", Chk_PrivateSend_Click)
    Ctrls["Text_PrivateSend"] := g.Add("Text", "x60 y" (optY + 25), "Output without encryption key")
    Ctrls["Chk_AssumeToken"] := g.Add("Checkbox", "x30 y" (optY + 50) " Checked", "")
    Ctrls["Chk_AssumeToken"].OnEvent("Click", Chk_AssumeToken_Click)
    Ctrls["Text_AssumeToken"] := g.Add("Text", "x60 y" (optY + 50), "Decrypt assuming encryption key is present")
    Ctrls["Text_TokenLen"] := g.Add("Text", "x400 y" optY, "Token Length:")
    Ctrls["Edit_TokenLen"] := g.Add("Edit", "x530 y" (optY - 2) " w50 h28 Number", "10")
    Ctrls["UD_TokenLen"] := g.Add("UpDown", "Range10-255", "10")
    Ctrls["UD_TokenLen"].OnEvent("Change", UD_TokenLen_Change)
    Ctrls["Btn_GenToken"] := g.Add("Button", "x590 y" (optY - 2) " w140", "Generate Token")
    Ctrls["Btn_GenToken"].OnEvent("Click", Btn_GenToken_Click)
    Ctrls["Chk_SecureToken"] := g.Add("Checkbox", "x740 y" optY " w15 h20")
    Ctrls["Chk_SecureToken"].OnEvent("Click", Chk_SecureToken_Click)
    Ctrls["Text_SecureToken"] := g.Add("Text", "x760 y" optY, "256-bit Key")

    ; --- Tab 2: Key Generator ---
    Ctrls["Tab_Main"].UseTab("Key Generator")
    passY := 50
    Ctrls["Text_Passphrase"] := g.Add("Text", "x30 y" passY, "Passphrase:")
    Ctrls["Edit_Passphrase"] := g.Add("Edit", "x110 y" (passY - 4) " w500 h28")
    
    hashY := passY + 40
    Ctrls["Text_HashPass"] := g.Add("Text", "x30 y" hashY, "PBKDF2:")
    Ctrls["DDL_HashPass"] := g.Add("DropDownList", "x90 y" (hashY - 2) " w100 Choose1", ["SHA-256", "SHA-512"])
    Ctrls["Text_Iterations"] := g.Add("Text", "x210 y" hashY, "Iterations:")
    Ctrls["Edit_Iterations"] := g.Add("Edit", "x300 y" (hashY - 4) " w80 h28 Number", "100000")
    Ctrls["UD_Iterations"] := g.Add("UpDown", "Range10000-10000000", "100000")
    Ctrls["Btn_GenPassphrase"] := g.Add("Button", "x400 y" (hashY - 4) " w160", "Gen from Passphrase")
    Ctrls["Btn_GenPassphrase"].OnEvent("Click", Btn_GenPassphrase_Click)
    
    genKeyY := hashY + 40
    Ctrls["Text_GenKey"] := g.Add("Text", "x30 y" genKeyY, "Generated Key:")
    Ctrls["Edit_GenKey"] := g.Add("Edit", "x130 y" (genKeyY - 4) " w480 h28 ReadOnly")
    
    storeY := genKeyY + 40
    Ctrls["Btn_StoreKey"] := g.Add("Button", "x30 y" storeY " w160", "Store Key")
    Ctrls["Btn_StoreKey"].OnEvent("Click", Btn_StoreKey_Click)
    Ctrls["Btn_ApplyKey"] := g.Add("Button", "x200 y" storeY " w160", "Apply as Active Key")
    Ctrls["Btn_ApplyKey"].OnEvent("Click", Btn_ApplyKey_Click)
    
    importY := storeY + 40
    Ctrls["Btn_ImportKeys"] := g.Add("Button", "x30 y" importY " w160", "Import Keys")
    Ctrls["Btn_ImportKeys"].OnEvent("Click", Btn_ImportKeys_Click)
    Ctrls["Btn_ClearHistory"] := g.Add("Button", "x200 y" importY " w160", "Clear History")
    Ctrls["Btn_ClearHistory"].OnEvent("Click", Btn_ClearHistory_Click)

    ; --- Tab 3: Encrypt File ---
    Ctrls["Tab_Main"].UseTab("Encrypt File")
    encFileY := 50
    Ctrls["Text_EncFileIn"] := g.Add("Text", "x30 y" encFileY, "Input File:")
    Ctrls["Edit_EncFileIn"] := g.Add("Edit", "x120 y" (encFileY - 4) " w580 h28 ReadOnly")
    Ctrls["Btn_EncFileBrowseIn"] := g.Add("Button", "x710 y" (encFileY - 4) " w100", "Browse...")
    Ctrls["Btn_EncFileBrowseIn"].OnEvent("Click", Enc_File_BrowseIn_Click)
    
    encFileOutY := encFileY + 40
    Ctrls["Text_EncFileOut"] := g.Add("Text", "x30 y" encFileOutY, "Output File:")
    Ctrls["Edit_EncFileOut"] := g.Add("Edit", "x120 y" (encFileOutY - 4) " w580 h28")
    Ctrls["Btn_EncFileBrowseOut"] := g.Add("Button", "x710 y" (encFileOutY - 4) " w100", "Browse...")
    Ctrls["Btn_EncFileBrowseOut"].OnEvent("Click", Enc_File_BrowseOut_Click)
    
    encFileOptY := encFileOutY + 40
    Ctrls["Text_EncFileMethod"] := g.Add("Text", "x30 y" encFileOptY, "Method:")
    Ctrls["DDL_EncFileMethod"] := g.Add("DropDownList", "x90 y" (encFileOptY - 4) " w100 Choose1", ["XOR", "AES-256"])
    Ctrls["DDL_EncFileMethod"].OnEvent("Change", Enc_File_Method_Change)
    Ctrls["Text_EncFileAESMode"] := g.Add("Text", "x210 y" encFileOptY, "Mode:")
    Ctrls["DDL_EncFileAESMode"] := g.Add("DropDownList", "x250 y" (encFileOptY - 4) " w100 Choose1", ["GCM", "CTR"])
    Ctrls["DDL_EncFileAESMode"].Enabled := false
    
    Ctrls["Chk_EncFilePrivateSend"] := g.Add("Checkbox", "x380 y" (encFileOptY - 4) " w15 h20")
    Ctrls["Text_EncFilePrivateSend"] := g.Add("Text", "x400 y" encFileOptY, "Omit the encryption key in the output file")
    
    encFileKeyY := encFileOptY + 40
    Ctrls["Text_EncFileKey"] := g.Add("Text", "x30 y" encFileKeyY, "Key:")
    Ctrls["Edit_EncFileKey"] := g.Add("Edit", "x70 y" (encFileKeyY - 4) " w310 h28")
    Ctrls["Btn_EncFileGenToken"] := g.Add("Button", "x390 y" (encFileKeyY - 4) " w120", "Generate Token")
    Ctrls["Btn_EncFileGenToken"].OnEvent("Click", Enc_File_GenToken_Click)
    Ctrls["Chk_EncFileSecureToken"] := g.Add("Checkbox", "x520 y" encFileKeyY " w15 h20")
    Ctrls["Chk_EncFileSecureToken"].OnEvent("Click", Chk_SecureToken_Click)
    Ctrls["Text_EncFileSecureToken"] := g.Add("Text", "x540 y" encFileKeyY, "256-bit Key")
    Ctrls["DDL_EncFileHistory"] := g.Add("DropDownList", "x640 y" (encFileKeyY - 2) " w160", [""])
    Ctrls["DDL_EncFileHistory"].OnEvent("Change", Enc_File_History_Change)
    
    encFileBtnY := encFileKeyY + 40
    Ctrls["Btn_EncFileEncrypt"] := g.Add("Button", "x30 y" encFileBtnY " w140", "Encrypt File")
    Ctrls["Btn_EncFileEncrypt"].OnEvent("Click", File_Encrypt_Click)
    
    encFileProgY := encFileBtnY + 50
    Ctrls["Prog_EncFile"] := g.Add("Progress", "x30 y" encFileProgY " w780 h20 Range0-100", 0)
    Ctrls["Text_EncFileStatus"] := g.Add("Text", "x30 y" (encFileProgY + 30) " w780", "Ready")

    ; --- Tab 4: Decrypt File ---
    Ctrls["Tab_Main"].UseTab("Decrypt File")
    decFileY := 50
    Ctrls["Text_DecFileIn"] := g.Add("Text", "x30 y" decFileY, "Input File:")
    Ctrls["Edit_DecFileIn"] := g.Add("Edit", "x120 y" (decFileY - 4) " w580 h28 ReadOnly")
    Ctrls["Btn_DecFileBrowseIn"] := g.Add("Button", "x710 y" (decFileY - 4) " w100", "Browse...")
    Ctrls["Btn_DecFileBrowseIn"].OnEvent("Click", Dec_File_BrowseIn_Click)
    
    decFileOutY := decFileY + 40
    Ctrls["Text_DecFileOutDir"] := g.Add("Text", "x30 y" decFileOutY, "Output Dir:")
    Ctrls["Edit_DecFileOutDir"] := g.Add("Edit", "x120 y" (decFileOutY - 4) " w580 h28 ReadOnly")
    Ctrls["Btn_DecFileBrowseOutDir"] := g.Add("Button", "x710 y" (decFileOutY - 4) " w100", "Browse...")
    Ctrls["Btn_DecFileBrowseOutDir"].OnEvent("Click", Dec_File_BrowseOutDir_Click)
    
    decFileNameY := decFileOutY + 40
    Ctrls["Text_DecFileOrigNameLabel"] := g.Add("Text", "x30 y" decFileNameY, "Original Name:")
    Ctrls["Text_DecFileOrigName"] := g.Add("Text", "x140 y" decFileNameY " w500 h28", "Will be detected upon input file selection.")
    
    decFileOptY := decFileNameY + 40
    Ctrls["Text_DecFileMethod"] := g.Add("Text", "x30 y" decFileOptY, "Method:")
    Ctrls["DDL_DecFileMethod"] := g.Add("DropDownList", "x90 y" (decFileOptY - 4) " w100 Choose1", ["XOR", "AES-256"])
    Ctrls["DDL_DecFileMethod"].OnEvent("Change", Dec_File_Method_Change)
    Ctrls["Text_DecFileAESMode"] := g.Add("Text", "x210 y" decFileOptY, "Mode:")
    Ctrls["DDL_DecFileAESMode"] := g.Add("DropDownList", "x250 y" (decFileOptY - 4) " w100 Choose1", ["GCM", "CTR"])
    Ctrls["DDL_DecFileAESMode"].Enabled := false
    
    decFileKeyY := decFileOptY + 40
    Ctrls["Text_DecFileKey"] := g.Add("Text", "x30 y" decFileKeyY, "Key:")
    Ctrls["Edit_DecFileKey"] := g.Add("Edit", "x70 y" (decFileKeyY - 4) " w560 h28")
    Ctrls["DDL_DecFileHistory"] := g.Add("DropDownList", "x640 y" (decFileKeyY - 2) " w160", [""])
    Ctrls["DDL_DecFileHistory"].OnEvent("Change", Dec_File_History_Change)
    
    decFileBtnY := decFileKeyY + 40
    Ctrls["Btn_DecFileDecrypt"] := g.Add("Button", "x30 y" decFileBtnY " w140", "Decrypt File")
    Ctrls["Btn_DecFileDecrypt"].OnEvent("Click", File_Decrypt_Click)
    
    decFileProgY := decFileBtnY + 50
    Ctrls["Prog_DecFile"] := g.Add("Progress", "x30 y" decFileProgY " w780 h20 Range0-100", 0)
    Ctrls["Text_DecFileStatus"] := g.Add("Text", "x30 y" (decFileProgY + 30) " w780", "Ready")
    
    Ctrls["Tab_Main"].UseTab()
    Ctrls["Text_Status"] := g.Add("Text", "x10 y" (optY + 90) " w820", "Ready")
    g.OnEvent("Close", Gui_Close)
    g.OnEvent("Size", Gui_Size)
    return g
}

Tab_Change(ctrl, *) {
    return
}

Method_Change(ctrl, *) {
    isAES := ctrl.Text = "AES-256"
    Ctrls["DDL_AESMode"].Enabled := isAES
}

InText_Change(*) {
    SyncInputs("Text")
}

InBin_Change(*) {
    SyncInputs("Bin")
}

InHex_Change(*) {
    SyncInputs("Hex")
}

Btn_Encrypt_Click(*) {
    if !State.Has("InputBuffer") || State["InputBuffer"].Size = 0 {
        Ctrls["Text_Status"].Value := "No input data"
        return
    }
    method := Ctrls["DDL_Method"].Text
    key := Ctrls["Edit_Key"].Value
    if key = "" {
        Ctrls["Text_Status"].Value := "Key required"
        return
    }
    if method = "XOR" {
        if StrLen(key) < 10 {
            Ctrls["Text_Status"].Value := "XOR key must be >= 10 chars"
            return
        }
        result := XOR_Encrypt(State["InputBuffer"], key)
        if !State["PrivateSend"] {
            keyBuf := Buffer(StrPut(key, "UTF-8"))
            StrPut(key, keyBuf, "UTF-8")
            keyDataLen := keyBuf.Size - 1
            combined := Buffer(keyDataLen + result.Size, 0)
            DllCall("RtlMoveMemory", "Ptr", combined.Ptr,                  "Ptr", keyBuf.Ptr, "UPtr", keyDataLen)
            DllCall("RtlMoveMemory", "Ptr", combined.Ptr + keyDataLen,     "Ptr", result.Ptr, "UPtr", result.Size)
            result := combined
        }
        SyncOutputs(result)
        Ctrls["Text_Status"].Value := "XOR Encrypted"
    } else {
        keyBuf := NormalizeKey(key)
        if Ctrls["DDL_AESMode"].Text = "GCM" {
            iv := GenRandomBytes(12)
            result := AES_GCM_Encrypt(State["InputBuffer"], keyBuf, iv)
            combined := Buffer(iv.Size + result.Size)
            DllCall("RtlMoveMemory", "Ptr", combined.Ptr, "Ptr", iv.Ptr, "UPtr", iv.Size)
            DllCall("RtlMoveMemory", "Ptr", combined.Ptr + iv.Size, "Ptr", result.Ptr, "UPtr", result.Size)
            SyncOutputs(combined)
            Ctrls["Text_Status"].Value := "AES-GCM Encrypted"
        } else {
            iv := GenRandomBytes(16)
            result := AES_CTR_Crypt(State["InputBuffer"], keyBuf, iv)
            combined := Buffer(iv.Size + result.Size)
            DllCall("RtlMoveMemory", "Ptr", combined.Ptr, "Ptr", iv.Ptr, "UPtr", iv.Size)
            DllCall("RtlMoveMemory", "Ptr", combined.Ptr + iv.Size, "Ptr", result.Ptr, "UPtr", result.Size)
            SyncOutputs(combined)
            Ctrls["Text_Status"].Value := "AES-CTR Encrypted"
        }
    }
    AddKeyToHistory(key)
}

Btn_Decrypt_Click(*) {
    if !State.Has("InputBuffer") || State["InputBuffer"].Size = 0 {
        Ctrls["Text_Status"].Value := "No input data"
        return
    }
    method := Ctrls["DDL_Method"].Text
    key := Ctrls["Edit_Key"].Value
    buf := State["InputBuffer"]
    if method = "XOR" {
        if State["AssumeToken"] {
            tokenLen := State["TokenLength"]
            text := Ctrls["Edit_InText"].Value
            cleanText := RegExReplace(text, "\s")
            isPureHex := RegExMatch(cleanText, "^[0-9A-Fa-f]+$") && Mod(StrLen(cleanText), 2) = 0 && StrLen(cleanText) > 0
            
            if State["InputSource"] = "Text" && !isPureHex && StrLen(text) > tokenLen {
                key := SubStr(text, 1, tokenLen)
                Ctrls["Edit_Key"].Value := key
                rest := RegExReplace(SubStr(text, tokenLen + 1), "\s")
                
                if RegExMatch(rest, "^[0-9A-Fa-f]+$") && Mod(StrLen(rest), 2) = 0 && StrLen(rest) > 0 {
                    buf := HexToBuf(rest)
                } else {
                    keyByteLen := Min(tokenLen * 2, buf.Size)
                    if buf.Size <= keyByteLen {
                        Ctrls["Text_Status"].Value := "Buffer too short for token"
                        return
                    }
                    keyBuf := Buffer(keyByteLen + 2, 0)
                    DllCall("RtlMoveMemory", "Ptr", keyBuf.Ptr, "Ptr", buf.Ptr, "UPtr", keyByteLen)
                    key := StrGet(keyBuf, "UTF-16")
                    Ctrls["Edit_Key"].Value := key
                    
                    dataBuf := Buffer(buf.Size - keyByteLen, 0)
                    DllCall("RtlMoveMemory", "Ptr", dataBuf.Ptr, "Ptr", buf.Ptr + keyByteLen, "UPtr", dataBuf.Size)
                    buf := dataBuf
                }
            } else {
                keyByteLen := Min(tokenLen, buf.Size)
                if buf.Size <= keyByteLen {
                    Ctrls["Text_Status"].Value := "Buffer too short for token"
                    return
                }
                keyBuf := Buffer(keyByteLen + 1, 0)
                DllCall("RtlMoveMemory", "Ptr", keyBuf.Ptr, "Ptr", buf.Ptr, "UPtr", keyByteLen)
                key := StrGet(keyBuf, "UTF-8")
                Ctrls["Edit_Key"].Value := key
                
                dataBuf := Buffer(buf.Size - keyByteLen, 0)
                DllCall("RtlMoveMemory", "Ptr", dataBuf.Ptr, "Ptr", buf.Ptr + keyByteLen, "UPtr", dataBuf.Size)
                buf := dataBuf
            }
        }
        
        if key = "" {
            Ctrls["Text_Status"].Value := "Key required"
            return
        }
        result := XOR_Decrypt(buf, key)
        SyncOutputs(result)
        Ctrls["Text_Status"].Value := "XOR Decrypted"
    } else {
        if key = "" {
            Ctrls["Text_Status"].Value := "Key required"
            return
        }
        keyBuf := NormalizeKey(key)
        if Ctrls["DDL_AESMode"].Text = "GCM" {
            if buf.Size < 12 {
                Ctrls["Text_Status"].Value := "Data too short"
                return
            }
            iv := Buffer(12)
            DllCall("RtlMoveMemory", "Ptr", iv.Ptr, "Ptr", buf.Ptr, "UPtr", 12)
            data := Buffer(buf.Size - 12)
            DllCall("RtlMoveMemory", "Ptr", data.Ptr, "Ptr", buf.Ptr + 12, "UPtr", buf.Size - 12)
            try {
                result := AES_GCM_Decrypt(data, keyBuf, iv)
                SyncOutputs(result)
                Ctrls["Text_Status"].Value := "AES-GCM Decrypted"
            } catch as e {
                Ctrls["Text_Status"].Value := "Decryption failed"
            }
        } else {
            if buf.Size < 16 {
                Ctrls["Text_Status"].Value := "Data too short"
                return
            }
            iv := Buffer(16)
            DllCall("RtlMoveMemory", "Ptr", iv.Ptr, "Ptr", buf.Ptr, "UPtr", 16)
            data := Buffer(buf.Size - 16)
            DllCall("RtlMoveMemory", "Ptr", data.Ptr, "Ptr", buf.Ptr + 16, "UPtr", buf.Size - 16)
            result := AES_CTR_Crypt(data, keyBuf, iv)
            SyncOutputs(result)
            Ctrls["Text_Status"].Value := "AES-CTR Decrypted"
        }
    }
}

Btn_Swap_Click(*) {
    if !State.Has("OutputBuffer")
        return
    State["Syncing"] := true
    Ctrls["Edit_InText"].Value := Ctrls["Edit_OutText"].Value
    Ctrls["Edit_InBin"].Value := Ctrls["Edit_OutBin"].Value
    Ctrls["Edit_InHex"].Value := Ctrls["Edit_OutHex"].Value
    State["InputBuffer"] := State["OutputBuffer"]
    State["InputSource"] := "Hex"
    State["Syncing"] := false
}

Btn_GenPassphrase_Click(*) {
    pass := Ctrls["Edit_Passphrase"].Value
    if pass = "" {
        Ctrls["Text_Status"].Value := "Enter passphrase first"
        return
    }
    salt := GenRandomBytes(16)
    passBuf := TextToBuf(pass)
    saltBuf := salt
    
    hashMethod := Ctrls["DDL_HashPass"].Text
    alg := hashMethod = "SHA-512" ? "SHA512" : "SHA256"
    
    iterStr := RegExReplace(Ctrls["Edit_Iterations"].Value, "\D")
    if iterStr = "" {
        iterStr := "100000"
    }
    iterations := Integer(iterStr)
    
    keyBuf := PBKDF2_DeriveKey(pass, saltBuf, iterations, 32, alg)
    Ctrls["Edit_GenKey"].Value := BufToHex(keyBuf)
    State["Salt"] := BufToHex(saltBuf)
    AddKeyToHistory(BufToHex(keyBuf))
}

Btn_ApplyKey_Click(*) {
    genKey := Ctrls["Edit_GenKey"].Value
    if genKey = "" {
        Ctrls["Text_Status"].Value := "No generated key to apply"
        return
    }
    Ctrls["Edit_Key"].Value := genKey
    State["CurrentKey"] := genKey
    Ctrls["Text_Status"].Value := "Generated key applied as active key"
}

Btn_StoreKey_Click(*) {
    key := Ctrls["Edit_Key"].Value
    if key = "" {
        Ctrls["Text_Status"].Value := "No key to store"
        return
    }
    if State["MasterPassword"] = "" {
        if !InitKeyStore() {
            MsgBox("Key store must be unlocked to save keys.", "Error")
            return
        }
    }
    AddKeyToHistory(key)
    SaveKeys()
    RefreshHistoryDDL()
    Ctrls["Text_Status"].Value := "Key stored"
}

Btn_ImportKeys_Click(*) {
    f := FileSelect(1, , "Select keylist file", "Text Files (*.txt)")
    if f = ""
        return
    storedHash := ""
    Loop Read, f {
        if A_Index = 1 {
            storedHash := Trim(A_LoopReadLine)
            break
        }
    }
    pwd := InputBox("Enter password for this keylist:", "Import", "Password")
    if pwd.Result != "OK"
        return
    hashBuf := Hash_BCrypt(TextToBuf(pwd.Value), "SHA256")
    hashHex := BufToHex(hashBuf)
    hashHex := StrReplace(hashHex, " ")
    if hashHex != storedHash {
        MsgBox("Incorrect password.", "Error", "Icon!")
        return
    }
    
    ; Ensure local keystore is unlocked before importing
    if State["MasterPassword"] = "" {
        if !InitKeyStore() {
            MsgBox("Local key store must be unlocked to save imported keys.", "Error")
            return
        }
    }
    
    masterKey := Storage_DeriveKey(pwd.Value)
    Loop Read, f {
        if A_Index = 1
            continue
        line := Trim(A_LoopReadLine)
        if line = ""
            continue
        parts := StrSplit(line, "|")
        if parts.Length >= 2 {
            try {
                decrypted := Storage_Decrypt(parts[2], masterKey)
                if decrypted != ""
                    AddKeyToHistory(decrypted)
            }
        }
    }
    SaveKeys()
    RefreshHistoryDDL()
    Ctrls["Text_Status"].Value := "Keys imported"
}

Btn_ClearHistory_Click(*) {
    State["KeyHistory"] := []
    SaveKeys()
    RefreshHistoryDDL()
    Ctrls["Text_Status"].Value := "History cleared"
}

DDL_History_Change(ctrl, *) {
    idx := ctrl.Value
    if idx < 1 || idx > State["KeyHistory"].Length
        return
    Ctrls["Edit_Key"].Value := State["KeyHistory"][idx]
}

Btn_CopyKey_Click(*) {
    A_Clipboard := Ctrls["Edit_Key"].Value
    Ctrls["Text_Status"].Value := "Key copied"
}

Btn_ClearKey_Click(*) {
    Ctrls["Edit_Key"].Value := ""
}

Chk_EnterOverride_Click(ctrl, *) {
    State["EnterOverride"] := ctrl.Value
}

Chk_PrivateSend_Click(ctrl, *) {
    State["PrivateSend"] := ctrl.Value
}

Chk_AssumeToken_Click(ctrl, *) {
    State["AssumeToken"] := ctrl.Value
}

UD_TokenLen_Change(ctrl, *) {
    lenStr := RegExReplace(Ctrls["Edit_TokenLen"].Value, "\D")
    if lenStr = "" {
        lenStr := "10"
    }
    val := Integer(lenStr)
    
    if val < 10 {
        Ctrls["Edit_TokenLen"].Value := 10
        val := 10
    }
    State["TokenLength"] := val
}

Chk_SecureToken_Click(ctrl, *) {
    State["UseSecureToken"] := ctrl.Value
    if Ctrls.Has("Chk_EncFileSecureToken") && ctrl != Ctrls["Chk_EncFileSecureToken"]
        Ctrls["Chk_EncFileSecureToken"].Value := ctrl.Value
}

Btn_GenToken_Click(*) {
    if State["UseSecureToken"] {
        key := GenSecureKey()
    } else {
        key := GenerateToken()
    }
    Ctrls["Edit_Key"].Value := key
    State["CurrentKey"] := key
    AddKeyToHistory(key)
}

Btn_ClearFields_Click(*) {
    Ctrls["Edit_InText"].Value := ""
    Ctrls["Edit_InBin"].Value := ""
    Ctrls["Edit_InHex"].Value := ""
    Ctrls["Edit_OutText"].Value := ""
    Ctrls["Edit_OutBin"].Value := ""
    Ctrls["Edit_OutHex"].Value := ""
    State["InputBuffer"] := Buffer(0)
    State["OutputBuffer"] := Buffer(0)
}

; --- File Encryptor Functions ---

Enc_File_BrowseIn_Click(*) {
    f := FileSelect(1, , "Select file to encrypt", "All Files (*.*)")
    if f != "" {
        Ctrls["Edit_EncFileIn"].Value := f
        if Ctrls["Edit_EncFileOut"].Value = "" {
            SplitPath(f, &fileName, &outDir, &ext, &nameNoExt)
            Ctrls["Edit_EncFileOut"].Value := outDir "\" nameNoExt ".bin"
        }
    }
}

Enc_File_BrowseOut_Click(*) {
    f := FileSelect("S 16", , "Select output file", "Binary Files (*.bin)")
    if f != "" {
        Ctrls["Edit_EncFileOut"].Value := f
    }
}

Enc_File_Method_Change(ctrl, *) {
    Ctrls["DDL_EncFileAESMode"].Enabled := (ctrl.Text = "AES-256")
}

Enc_File_GenToken_Click(*) {
    if State["UseSecureToken"] {
        key := GenSecureKey()
    } else {
        key := GenerateToken()
    }
    Ctrls["Edit_EncFileKey"].Value := key
    AddKeyToHistory(key)
}

Enc_File_History_Change(ctrl, *) {
    idx := ctrl.Value
    if idx < 1 || idx > State["KeyHistory"].Length
        return
    Ctrls["Edit_EncFileKey"].Value := State["KeyHistory"][idx]
}

File_Encrypt_Click(*) {
    inFile := Ctrls["Edit_EncFileIn"].Value
    outFile := Ctrls["Edit_EncFileOut"].Value
    key := Ctrls["Edit_EncFileKey"].Value
    method := Ctrls["DDL_EncFileMethod"].Text
    mode := Ctrls["DDL_EncFileAESMode"].Text
    privateSend := Ctrls["Chk_EncFilePrivateSend"].Value
    
    if inFile = "" || outFile = "" {
        Ctrls["Text_EncFileStatus"].Value := "Please select input and output files."
        return
    }
    if key = "" && !privateSend {
        Ctrls["Text_EncFileStatus"].Value := "Key required if Private Send is unchecked."
        return
    }
    
    if FileExist(outFile) {
        res := MsgBox("Output file exists. Overwrite?", "Warning", "YesNo")
        if res = "No"
            return
    }
    
    fIn := FileOpen(inFile, "r")
    if !fIn {
        Ctrls["Text_EncFileStatus"].Value := "Failed to open input file."
        return
    }
    fOut := FileOpen(outFile, "w")
    if !fOut {
        fIn.Close()
        Ctrls["Text_EncFileStatus"].Value := "Failed to open output file."
        return
    }
    
    totalSize := fIn.Length
    chunkSize := 1048576 ; 1MB
    
    ; 1. Write Header
    fOut.Write("ACRF")
    
    SplitPath(inFile, &fileNameOnly)
    nameBuf := Buffer(StrPut(fileNameOnly, "UTF-8") - 1)
    StrPut(fileNameOnly, nameBuf, StrLen(fileNameOnly), "UTF-8")
    fOut.RawWrite(IntToBuf(nameBuf.Size).Ptr, 4)
    fOut.RawWrite(nameBuf.Ptr, nameBuf.Size)
    
    if privateSend {
        fOut.RawWrite(IntToBuf(0).Ptr, 4)
    } else {
        keyBuf := Buffer(StrPut(key, "UTF-8") - 1)
        StrPut(key, keyBuf, StrLen(key), "UTF-8")
        fOut.RawWrite(IntToBuf(keyBuf.Size).Ptr, 4)
        fOut.RawWrite(keyBuf.Ptr, keyBuf.Size)
    }
    
    ; 2. Generate and Write IV
    if method = "AES-256" && mode = "GCM" {
        if totalSize > 104857600 {
            MsgBox("GCM mode is limited to 100MB for files. Please use CTR for larger files.", "Error")
            fIn.Close(), fOut.Close()
            return
        }
        iv := GenRandomBytes(12)
    } else if method = "AES-256" && mode = "CTR" {
        iv := GenRandomBytes(16)
    } else {
        iv := GenRandomBytes(16)
    }
    fOut.RawWrite(iv.Ptr, iv.Size)
    
    ; 3. Encrypt Payload
    if method = "AES-256" && mode = "GCM" {
        plainBuf := Buffer(totalSize)
        fIn.RawRead(plainBuf.Ptr, totalSize)
        keyBuf := NormalizeKey(key)
        encBuf := AES_GCM_Encrypt(plainBuf, keyBuf, iv)
        fOut.RawWrite(encBuf.Ptr, encBuf.Size)
        Ctrls["Prog_EncFile"].Value := 100
    } else if method = "AES-256" && mode = "CTR" {
        keyBuf := NormalizeKey(key)
        counter := Buffer(16)
        DllCall("RtlMoveMemory", "Ptr", counter.Ptr, "Ptr", iv.Ptr, "UPtr", 16)
        
        read := 0
        while read < totalSize {
            thisChunk := Min(chunkSize, totalSize - read)
            chunkBuf := Buffer(thisChunk)
            fIn.RawRead(chunkBuf.Ptr, thisChunk)
            
            encChunk := AES_CTR_CryptChunk(chunkBuf, keyBuf, counter)
            fOut.RawWrite(encChunk.Ptr, encChunk.Size)
            
            read += thisChunk
            Ctrls["Prog_EncFile"].Value := Floor((read / totalSize) * 100)
            Ctrls["Text_EncFileStatus"].Value := "Encrypting... " Ctrls["Prog_EncFile"].Value "%"
        }
    } else {
        read := 0
        while read < totalSize {
            thisChunk := Min(chunkSize, totalSize - read)
            chunkBuf := Buffer(thisChunk)
            fIn.RawRead(chunkBuf.Ptr, thisChunk)
            
            encChunk := XOR_EncryptChunk(chunkBuf, key, read)
            fOut.RawWrite(encChunk.Ptr, encChunk.Size)
            
            read += thisChunk
            Ctrls["Prog_EncFile"].Value := Floor((read / totalSize) * 100)
            Ctrls["Text_EncFileStatus"].Value := "Encrypting... " Ctrls["Prog_EncFile"].Value "%"
        }
    }
    
    fIn.Close()
    fOut.Close()
    Ctrls["Text_EncFileStatus"].Value := "Encryption Complete!"
    AddKeyToHistory(key)
}

; --- File Decryptor Functions ---

Dec_File_BrowseIn_Click(*) {
    f := FileSelect(1, , "Select file to decrypt", "AutoCrypt Files (*.bin)")
    if f != "" {
        Ctrls["Edit_DecFileIn"].Value := f
        ; Read header instantly to display original name
        fIn := FileOpen(f, "r")
        if fIn {
            sigBuf := Buffer(4)
            fIn.RawRead(sigBuf.Ptr, 4)
            if StrGet(sigBuf, 4, "UTF-8") != "ACRF" {
                Ctrls["Text_DecFileOrigName"].Value := "Invalid AutoCrypt file!"
                Ctrls["Edit_DecFileKey"].Value := ""
                fIn.Close()
                return
            }
            lenBuf := Buffer(4)
            fIn.RawRead(lenBuf.Ptr, 4)
            nameLen := NumGet(lenBuf, 0, "UInt")
            nameBuf := Buffer(nameLen)
            fIn.RawRead(nameBuf.Ptr, nameLen)
            origName := StrGet(nameBuf, nameLen, "UTF-8")
            Ctrls["Text_DecFileOrigName"].Value := origName
            
            fIn.RawRead(lenBuf.Ptr, 4)
            keyLen := NumGet(lenBuf, 0, "UInt")
            if keyLen > 0 {
                keyBufRead := Buffer(keyLen)
                fIn.RawRead(keyBufRead.Ptr, keyLen)
                detectedKey := StrGet(keyBufRead, keyLen, "UTF-8")
                Ctrls["Edit_DecFileKey"].Value := detectedKey
            } else {
                Ctrls["Edit_DecFileKey"].Value := ""
            }
            fIn.Close()
        }
    }
}

Dec_File_BrowseOutDir_Click(*) {
    d := DirSelect(, 3, "Select Output Directory")
    if d != "" {
        Ctrls["Edit_DecFileOutDir"].Value := d
    }
}

Dec_File_Method_Change(ctrl, *) {
    Ctrls["DDL_DecFileAESMode"].Enabled := (ctrl.Text = "AES-256")
}

Dec_File_History_Change(ctrl, *) {
    idx := ctrl.Value
    if idx < 1 || idx > State["KeyHistory"].Length
        return
    Ctrls["Edit_DecFileKey"].Value := State["KeyHistory"][idx]
}

File_Decrypt_Click(*) {
    inFile := Ctrls["Edit_DecFileIn"].Value
    outDir := Ctrls["Edit_DecFileOutDir"].Value
    method := Ctrls["DDL_DecFileMethod"].Text
    mode := Ctrls["DDL_DecFileAESMode"].Text
    
    if inFile = "" || outDir = "" {
        Ctrls["Text_DecFileStatus"].Value := "Please select input file and output directory."
        return
    }
    
    fIn := FileOpen(inFile, "r")
    if !fIn {
        Ctrls["Text_DecFileStatus"].Value := "Failed to open input file."
        return
    }
    
    ; 1. Read Header
    sigBuf := Buffer(4)
    fIn.RawRead(sigBuf.Ptr, 4)
    if StrGet(sigBuf, 4, "UTF-8") != "ACRF" {
        Ctrls["Text_DecFileStatus"].Value := "Not a valid AutoCrypt file!"
        fIn.Close()
        return
    }
    
    lenBuf := Buffer(4)
    fIn.RawRead(lenBuf.Ptr, 4)
    nameLen := NumGet(lenBuf, 0, "UInt")
    
    nameBuf := Buffer(nameLen)
    fIn.RawRead(nameBuf.Ptr, nameLen)
    origFileName := StrGet(nameBuf, nameLen, "UTF-8")
    
    fIn.RawRead(lenBuf.Ptr, 4)
    keyLen := NumGet(lenBuf, 0, "UInt")
    
    if keyLen > 0 {
        keyBufRead := Buffer(keyLen)
        fIn.RawRead(keyBufRead.Ptr, keyLen)
        detectedKey := StrGet(keyBufRead, keyLen, "UTF-8")
        key := detectedKey
    } else {
        key := Ctrls["Edit_DecFileKey"].Value
        if key = "" {
            Ctrls["Text_DecFileStatus"].Value := "No key in file. Please enter key manually."
            fIn.Close()
            return
        }
    }
    
    outFile := RTrim(outDir, "\") "\" origFileName
    if FileExist(outFile) {
        res := MsgBox("Output file exists. Overwrite?", "Warning", "YesNo")
        if res = "No"
            return
    }
    
    ; 2. Read IV
    ivSize := (method = "AES-256" && mode = "GCM") ? 12 : 16
    iv := Buffer(ivSize)
    fIn.RawRead(iv.Ptr, ivSize)
    
    totalPayload := fIn.Length - fIn.Pos
    fOut := FileOpen(outFile, "w")
    if !fOut {
        fIn.Close()
        Ctrls["Text_DecFileStatus"].Value := "Failed to open output file."
        return
    }
    
    chunkSize := 1048576 ; 1MB
    
    ; 3. Decrypt Payload
    if method = "AES-256" && mode = "GCM" {
        if totalPayload > 104857616 {
            MsgBox("GCM mode is limited to 100MB for files.", "Error")
            fIn.Close(), fOut.Close()
            return
        }
        cipherBuf := Buffer(totalPayload)
        fIn.RawRead(cipherBuf.Ptr, totalPayload)
        keyBuf := NormalizeKey(key)
        plainBuf := AES_GCM_Decrypt(cipherBuf, keyBuf, iv)
        if plainBuf.Size = 0 {
            Ctrls["Text_DecFileStatus"].Value := "Decryption Failed (Wrong Key/Corrupted)."
            fOut.Close()
            FileDelete(outFile)
            fIn.Close()
            return
        }
        fOut.RawWrite(plainBuf.Ptr, plainBuf.Size)
        Ctrls["Prog_DecFile"].Value := 100
    } else if method = "AES-256" && mode = "CTR" {
        keyBuf := NormalizeKey(key)
        counter := Buffer(16)
        DllCall("RtlMoveMemory", "Ptr", counter.Ptr, "Ptr", iv.Ptr, "UPtr", 16)
        
        read := 0
        while read < totalPayload {
            thisChunk := Min(chunkSize, totalPayload - read)
            chunkBuf := Buffer(thisChunk)
            fIn.RawRead(chunkBuf.Ptr, thisChunk)
            
            plainChunk := AES_CTR_CryptChunk(chunkBuf, keyBuf, counter)
            fOut.RawWrite(plainChunk.Ptr, plainChunk.Size)
            
            read += thisChunk
            Ctrls["Prog_DecFile"].Value := Floor((read / totalPayload) * 100)
            Ctrls["Text_DecFileStatus"].Value := "Decrypting... " Ctrls["Prog_DecFile"].Value "%"
        }
    } else {
        read := 0
        while read < totalPayload {
            thisChunk := Min(chunkSize, totalPayload - read)
            chunkBuf := Buffer(thisChunk)
            fIn.RawRead(chunkBuf.Ptr, thisChunk)
            
            plainChunk := XOR_EncryptChunk(chunkBuf, key, read)
            fOut.RawWrite(plainChunk.Ptr, plainChunk.Size)
            
            read += thisChunk
            Ctrls["Prog_DecFile"].Value := Floor((read / totalPayload) * 100)
            Ctrls["Text_DecFileStatus"].Value := "Decrypting... " Ctrls["Prog_DecFile"].Value "%"
        }
    }
    
    fIn.Close()
    fOut.Close()
    Ctrls["Text_DecFileStatus"].Value := "Decryption Complete!"
}

Gui_Close(*) {
    if State["KeyHistory"].Length > 0 && State["MasterPassword"] != ""
        SaveKeys()
    ExitApp()
}

Gui_Size(guiObj, MinMax, Width, Height) {
    if MinMax = -1
        return
}

$Enter::
{
    if !State["EnterOverride"] || State["Initializing"] {
        SendInput("{Enter}")
        return
    }
    if WinActive("ahk_id " State["hGui"].Hwnd) {
        SendInput("{Enter}")
        Btn_Encrypt_Click()
        return
    }
    ClipSaved := ClipboardAll()
    A_Clipboard := ""
    SendInput("^a")
    Sleep(10)
    SendInput("^c")
    copied := ""
    Loop 50 {
        if A_Clipboard != "" {
            copied := A_Clipboard
            break
        }
        Sleep(10)
    }
    if copied = "" {
        A_Clipboard := ClipSaved
        return
    }
    Ctrls["Edit_InText"].Value := copied
    SyncInputs("Text")
    if Ctrls["Edit_Key"].Value = ""
        Ctrls["Edit_Key"].Value := GenerateToken()
    Btn_Encrypt_Click()
    if State.Has("OutputBuffer") && State["OutputBuffer"].Size > 0 {
        outHex := BufToHex(State["OutputBuffer"])
        outHex := StrReplace(outHex, " ")
        A_Clipboard := outHex
        Sleep(30)
        SendInput("^v")
        Sleep(40)
        SendInput("{Enter}")
    }
    Sleep(80)
    A_Clipboard := ClipSaved
}

State["Initializing"] := true
State["Theme"] := Theme_Load(Paths["Theme"])
InitKeyStore()
State["hGui"] := BuildGui()
Method_Change(Ctrls["DDL_Method"], "")
Theme_Apply(State["hGui"], State["Theme"])
RefreshHistoryDDL()
State["hGui"].Show()
State["Initializing"] := false 