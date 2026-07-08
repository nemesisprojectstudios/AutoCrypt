# AutoCrypt
AutoHotkey v2.1-alpha text and file encryption tool
## Introduction
We're in the years when e2e (end-to-end) encryption is slowly disappearing. Transferring messages or files securely is not as simple as it used to be, we have to resort to using Tor or trust random people's software with our data. Which is why I have worked on projects such as XORCrypt and now AutoCrypt, to provide open-source alternatives - built in AutoHotkey.
## Origin
AutoCrypt started as an AutoHotkey v2 recreation of XORCrypt. Eventually it received many additional features, turning it into a new project.
## Requirements
- Any Windows 10/11 with the required Windows Cryptography API DLLs and Bcrypt DLLs listed under *Cryptographical Backend*
- Any Linux-based system able to run the Proton Experimental compatibility layer through Steam (*IMPORTANT NOTE: Hotkeys will not work on linux. Proton provides the cryptography functionalities and the filesystem extensions needed, but it cannot provide input interception required by AutoHotkey hotkey functionalities*) (Tested successfully on CachyOS)
## Cryptographical backend  
AutoCrypt, similarly to XORCrypt, relies on Windows Cryptography API and Bcrypt DLLs. The cryptography frameworks simply calls these built-in DLLs to encrypt and decrypt data.  
The following cryptographical algorithms are used currently:  
- XOR encryption (input -> input binary -> perform Bitwise-XOR operation against a key -> output binary -> output)
- AES-256-GCM
- AES-256-CTR
- PBKDF2-SHA-256
- PBKDF2-SHA-512

For our main encryption-decryption backend, we use XOR and AES. We use PBKDF2 as a backend for our random key generator, which generates 256-bit keys suitable for both AES-256 encryption and XOR, or to be used as passwords (given the relatively high entropy that PBKDF2 produces on 100'000 iterations)  
The encryption used for binary headers at file encryption uses a custom combination of XOR and AES to produce a header that is only decryptable using our automatic detection-decryption protocol.
# Modules
AutoCrypt consists of 5 main modules:  
- Text encryption tool
- Key/Password generator (derived from a custom passphrase and randomized salt)
- File encryption tool (file -> output.bin)
- File decryption tool (output.bin -> file)
- Key history and storage

Our file encryption-decryption tools use a custom architecture and aren't designed to work with other internal binary structures.
## Text encryption tool
The text encryption tool consists of multiple fields and buttons.  
### Input Fields
The user is given three input fields:
- Raw Text (UTF-16 compatible)
- Binary (Separated bytes written in human-readable hexadecimal format)
- Hexadecimal (A single string constructed from hexadecimal bytes)

Each of these fields accepts input. Invalid inputs in binary/hexadecimal fields will simply throw errors until we introduce an input validator.
### Output fields
Three output fields are offered, similarly to input fields.  
However, when encrypting text, output bytes may point to non-unicode characters and provide corrupt raw text output. In this case, use the hexadecimal output instead.  
### Encryption
The encrypt button simply takes the input fields' content (as the three fields are synced) and converts it to a buffer object. The buffer object is then treated accordingly to the encryption protocol selected and then is converted back to be output into the output fields.  
Encryption can be made by omitting the encryption key from the output. This can be done via a checkbox at the bottom left.  
While AES can securely encrypt large amounts of data with just a 256-bit key, XOR is a bitwise operation. XOR encryption works by taking the first bit of the cyphertext and the key and XOR-ing the two, producing an output. When the end of the key is reached, XOR simply takes the first bit of the key again and continues until the end of the cyphertext. Therefore it is recommended to provide an XOR encryption key or token that's near similar length as the input text.
### Decryption
The decrypt button takes the input fields' content and converts it to a buffer object. The buffer object is then ran through the decryption protocol selected and then is converted back to be output into the output fields.  
By default, this assumes that the encryption key is present in the given datastream. The program auto-detects the key and replaces the active key with it. However when decrypting data that has the key omitted, you must disable the assumption and provide the key manually
### Swapping and clearing fields
These buttons work as described: Swap I/O swaps the content of the input and output fields, Clear Fields clears all data from the fields.
### Key or Token?
The encryption methods in AutoCrypt all use a key to encrypt text to make decryption possible later. But AES-256 requires a 256-bit key, while XOR can work with even a single bit value. Therefore we introduced our own approach:
- Keys are 256 bits (32 bytes) and hexadecimal
- Tokens are 10 or more characters and UTF-16 (which makes 2 bytes = 16 bits per character)
  
You can generate a random 256-bit key or random token with a custom length, or write your own key. Be aware that while AES requires 256-bit keys to be secure, shorter keys are also passed which weakens encryption.
### Enter key override
***Note: This is a Windows-only function. This does not work if AutoCrypt is ran through compatibility***  
One of our features to make text encryption less annoying and more automatic. When the enter key is hit, AutoCrypt copies everything by first backing up the clipboard then sending `Ctrl+A` and `Ctrl+C`. Then the clipboard contents are encrypted with the current settings (including options such as protocol, method and whether to omit the key from the output) and pasted back. Finally, the clipboard contents are restored.  
When using this feature to exchange messages, we recommend that you first generate a 256-bit key and include it in the first message and omit it for the rest of the message exchange. This allows the recipient to get the key and decrypt the rest of the messages using it. It is advised to cycle keys often either way.
## Key/password generator
We use PBKDF2 to derive 256-bit hashes from a passhprase using random salt. We allow users to specify the number of iterations PBKDF uses, but a minimum of 100'000 is recommended for sufficient entropy.  
The generator workflow is simple: 
- Take a passphrase from the user
- Generate a random salt
- Add the salt to the passphrase
- Run PBKDF2 with SHA-256 or 512 as base
- Output a 256-bit hash
  
The hashes produced by the generator are suitable for AES-256 encryption, and also XOR encryption for data shorter than 256 bits (32 bytes). For XOR encryption, it's better to use the token generator on the first tab with a custom length.  
This tab also has the options to save the produced key into the key storage or to simply pass it to all other key fields.  
On this tab you'll also find the option to import a keylist and to clear the key history. These functionalities are explained later at the *Key history and storage* module
## File encryption
AutoCrypt also offers the ability to encrypt files. This is done with the following workflow:
- Take an input file
- Create an output binary file
- Compute a custom binary header with the original filename and optionally, the encryption key.
- Encrypt the header with a custom multi-layer encryption algorithm and load it into the binary file
- Take the input file's contents (by treating it as a readable binary buffer) and encrypt it with the specified protocol and key, then load it into the binary file

It is advised to omit the key from the encrypted file's header to ensure maximal security and transfer it separately and securely to the recipient. Also recommended to use a proper encryption key (very long token for XOR and 256-bit key for AES)
## File decryption
AutoCrypt is able to detect and decrypt files that were encrypted using it's own protocols.  
This is done with the following workflow:  
- Take an input binary file
- Take a directory to put the output file into
- Check the header to verify whether it is an AutoCrypt-encrypted file
- If the header is detected and verified, check if there is a key provided in the header
- If a key is provided, override the user's active key. If not, take the user's key
- Detect the original filename and extension (for example: testFile.exe or testDocument.docx)
- Create a file with the original name and extension in the output directory
- Decrypt the rest of the binary file and load the decrypted bytes into the output file, restoring it's contents
## Key history and storage
### Storing and handling keys
Upon starting, AutoCrypt asks whether the user wants to store their keys. If yes, AutoCrypt asks for a master password.  
From the master password, a header is computed for the keys.txt file using PBKDF2-SHA-256.  
AutoCrypt keeps a list of all keys used in the session. If a keys.txt file was created with a master password, AutoCrypt will encrypt and load the list of keys into the file using the computed PBKDF2 hash as the encryption key to store the keys securely.
If a keys.txt file is already present, AutoCrypt will ask for the master password on startup and load the keylist if the correct password is provided.
### Loading keylists
On the second tab (*Key/Password generator* module), there's a button to **load keylists**. When this is used, the user is asked to select a file and then provide the master password of that keylist. On failure, the keylist is simply not loaded.
### Clearing key history and storage
On the second tab (*Key/Password generator* module), there's a button to **clear key history**. When this is used, the current key storage file is wiped, only keeping the header containing the password of the keylist. The current key history is also deleted.
