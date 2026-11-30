"""Native credential stores with opaque references and no interactive fallback.

Windows uses the user's Credential Manager. Linux uses an existing unlocked
Secret Service collection and never calls Prompt or Unlock. macOS uses Security
framework with kSecUseAuthenticationUIFail. An absent/locked vault is an explicit
availability failure, never permission to persist a plaintext signing secret.
Native adapters require real-host qualification before production registration.
"""
from __future__ import annotations

import ctypes
import re
import sys
import uuid


class VaultError(RuntimeError):
    pass


def _reference(value):
    if not isinstance(value,str) or not re.fullmatch(r"rsecret_[0-9a-f]{32}",value):
        raise VaultError("invalid_secret_reference")
    return value


def _secret(value):
    if not isinstance(value,bytes) or not 1 <= len(value) <= 2048:
        raise VaultError("invalid_secret_size")
    return value


class WindowsCredentialVault:
    def __init__(self, namespace="Runner.Universal"):
        if sys.platform != "win32":
            raise VaultError("windows_credential_manager_unavailable")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",namespace):
            raise VaultError("invalid_vault_namespace")
        from ctypes import wintypes
        class Credential(ctypes.Structure):
            _fields_=[("Flags",wintypes.DWORD),("Type",wintypes.DWORD),
                ("TargetName",wintypes.LPWSTR),("Comment",wintypes.LPWSTR),
                ("LastWritten",wintypes.FILETIME),("CredentialBlobSize",wintypes.DWORD),
                ("CredentialBlob",ctypes.POINTER(ctypes.c_ubyte)),("Persist",wintypes.DWORD),
                ("AttributeCount",wintypes.DWORD),("Attributes",ctypes.c_void_p),
                ("TargetAlias",wintypes.LPWSTR),("UserName",wintypes.LPWSTR)]
        self.Credential=Credential
        self.api=ctypes.WinDLL("Advapi32.dll",use_last_error=True)
        self.api.CredWriteW.argtypes=[ctypes.POINTER(Credential),wintypes.DWORD]
        self.api.CredWriteW.restype=wintypes.BOOL
        self.api.CredReadW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.POINTER(ctypes.POINTER(Credential))]
        self.api.CredReadW.restype=wintypes.BOOL
        self.api.CredDeleteW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD]
        self.api.CredDeleteW.restype=wintypes.BOOL
        self.api.CredFree.argtypes=[ctypes.c_void_p]
        self.api.CredFree.restype=None
        self.namespace=namespace

    def _target(self,reference):
        return self.namespace+"/"+_reference(reference)

    def put(self,value):
        value=_secret(value)
        reference="rsecret_"+uuid.uuid4().hex
        blob=(ctypes.c_ubyte*len(value)).from_buffer_copy(value)
        credential=self.Credential()
        credential.Type=1  # CRED_TYPE_GENERIC
        credential.TargetName=self._target(reference)
        credential.CredentialBlobSize=len(value)
        credential.CredentialBlob=ctypes.cast(blob,ctypes.POINTER(ctypes.c_ubyte))
        credential.Persist=2  # CRED_PERSIST_LOCAL_MACHINE, same Windows user
        credential.UserName="Runner"
        try:
            if not self.api.CredWriteW(ctypes.byref(credential),0):
                raise VaultError("credential_write_denied")
        finally:
            ctypes.memset(blob,0,len(value))
        return reference

    def get(self,reference):
        pointer=ctypes.POINTER(self.Credential)()
        if not self.api.CredReadW(self._target(reference),1,0,ctypes.byref(pointer)):
            raise VaultError("credential_unavailable")
        try:
            credential=pointer.contents
            if not 1 <= credential.CredentialBlobSize <= 2048:
                raise VaultError("credential_size_invalid")
            return ctypes.string_at(credential.CredentialBlob,credential.CredentialBlobSize)
        finally:
            self.api.CredFree(pointer)

    def delete(self,reference):
        if not self.api.CredDeleteW(self._target(reference),1,0):
            if ctypes.get_last_error()!=1168:  # ERROR_NOT_FOUND is idempotent
                raise VaultError("credential_delete_denied")


class SecretServiceVault:
    """Requires the optional pinned SecretStorage dependency, installed by OS.

    Calls the standard Secret Service D-Bus interface directly for mutations so
    the convenience library cannot automatically display a provider prompt.
    """
    def __init__(self, namespace="Runner.Universal"):
        if not sys.platform.startswith("linux"):
            raise VaultError("secret_service_unavailable")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",namespace):
            raise VaultError("invalid_vault_namespace")
        try:
            import secretstorage
            from secretstorage.collection import Collection
            from secretstorage.util import open_session,format_secret
            from secretstorage.item import Item
            from jeepney import DBusAddress,new_method_call
            self.connection=secretstorage.dbus_init()
            # Do not use get_default_collection: it may create one with a prompt.
            self.session=open_session(self.connection)
            if getattr(self.session,"encrypted",False) is not True:
                raise VaultError("encrypted_secret_service_session_required")
            self.collection=Collection(self.connection,session=self.session)
            self.collection.ensure_not_locked()
        except Exception:
            raise VaultError("unlocked_native_secret_service_required") from None
        self.namespace=namespace
        self._address,self._message,self._format,self._Item=DBusAddress,new_method_call,format_secret,Item

    def _call(self,path,interface,method,signature=None,body=()):
        try:
            address=self._address(path,bus_name="org.freedesktop.secrets",interface=interface)
            message=self._message(address,method,signature,body)
            reply=self.connection.send_and_get_reply(message,timeout=10)
            from jeepney.low_level import MessageType
            if reply.header.message_type == MessageType.error:
                raise VaultError("secret_service_operation_denied")
            return reply.body
        except VaultError:
            raise
        except Exception:
            raise VaultError("secret_service_operation_unavailable") from None

    def _attributes(self,reference):
        return {"application":self.namespace,"runner-reference":_reference(reference)}

    def _dismiss(self,prompt):
        if prompt and prompt!="/":
            self._call(prompt,"org.freedesktop.Secret.Prompt","Dismiss")
            raise VaultError("native_vault_requires_interaction")

    def put(self,value):
        value=_secret(value)
        reference="rsecret_"+uuid.uuid4().hex
        try:
            self.collection.ensure_not_locked()
            properties={"org.freedesktop.Secret.Item.Label":("s",self.namespace+" signing key"),
                "org.freedesktop.Secret.Item.Attributes":("a{ss}",self._attributes(reference))}
            item,prompt=self._call(self.collection.collection_path,"org.freedesktop.Secret.Collection",
                "CreateItem","a{sv}(oayays)b",(properties,self._format(self.session,value,"application/octet-stream"),False))
            self._dismiss(prompt)
            if item=="/":
                raise VaultError("native_vault_requires_interaction")
            return reference
        except VaultError:
            raise
        except Exception:
            raise VaultError("secret_service_write_denied") from None

    def _find(self,reference):
        try:
            self.collection.ensure_not_locked()
            items=list(self.collection.search_items(self._attributes(reference)))
        except Exception:
            raise VaultError("secret_service_read_denied") from None
        if len(items)>1:
            raise VaultError("ambiguous_secret_reference")
        return items[0] if items else None

    def get(self,reference):
        item=self._find(reference)
        if item is None:
            raise VaultError("credential_unavailable")
        try:
            item.ensure_not_locked()
            return _secret(item.get_secret())
        except Exception:
            raise VaultError("secret_service_read_denied") from None

    def delete(self,reference):
        item=self._find(reference)
        if item is not None:
            prompt,=self._call(item.item_path,"org.freedesktop.Secret.Item","Delete")
            self._dismiss(prompt)


class MacOSKeychainVault:
    """Security.framework calls with UI forbidden, never the interactive CLI."""
    def __init__(self,namespace="Runner.Universal"):
        if sys.platform!="darwin":
            raise VaultError("macos_keychain_unavailable")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",namespace):
            raise VaultError("invalid_vault_namespace")
        self.namespace=namespace
        self.cf=ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        self.sec=ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
        vp=ctypes.c_void_p; size=ctypes.c_long
        signatures={"CFStringCreateWithCString":([vp,ctypes.c_char_p,ctypes.c_uint32],vp),
            "CFDataCreate":([vp,vp,size],vp),"CFDictionaryCreateMutable":([vp,size,vp,vp],vp),
            "CFDictionarySetValue":([vp,vp,vp],None),"CFRelease":([vp],None),
            "CFDataGetLength":([vp],size),"CFDataGetBytePtr":([vp],vp)}
        for name,(args,result) in signatures.items():
            function=getattr(self.cf,name);function.argtypes=args;function.restype=result
        for name,args in {"SecItemAdd":[vp,ctypes.POINTER(vp)],"SecItemCopyMatching":[vp,ctypes.POINTER(vp)],
                          "SecItemDelete":[vp]}.items():
            function=getattr(self.sec,name);function.argtypes=args;function.restype=ctypes.c_int32
        self.true=vp.in_dll(self.cf,"kCFBooleanTrue").value

    def _constant(self,name):
        try:
            return ctypes.c_void_p.in_dll(self.sec,name).value
        except Exception:
            raise VaultError("required_keychain_policy_unavailable") from None

    def _string(self,value):
        pointer=self.cf.CFStringCreateWithCString(None,value.encode(),0x08000100)
        if not pointer:
            raise VaultError("keychain_allocation_failed")
        return pointer

    def _query(self,reference,value=None,read=False):
        # Callback constants are structures, not CF object pointers. Their
        # addresses are passed directly to CFDictionaryCreateMutable.
        keys=ctypes.addressof(ctypes.c_byte.in_dll(self.cf,"kCFTypeDictionaryKeyCallBacks"))
        values=ctypes.addressof(ctypes.c_byte.in_dll(self.cf,"kCFTypeDictionaryValueCallBacks"))
        query=self.cf.CFDictionaryCreateMutable(None,0,keys,values)
        if not query:
            raise VaultError("keychain_allocation_failed")
        owned=[]
        try:
            def put(key,item):
                self.cf.CFDictionarySetValue(query,self._constant(key),item)
            put("kSecClass",self._constant("kSecClassGenericPassword"))
            for key,text in [("kSecAttrService",self.namespace),("kSecAttrAccount",_reference(reference))]:
                item=self._string(text);owned.append(item);put(key,item)
            put("kSecUseAuthenticationUI",self._constant("kSecUseAuthenticationUIFail"))
            put("kSecUseDataProtectionKeychain",self.true)
            if read:
                put("kSecReturnData",self.true)
                put("kSecMatchLimit",self._constant("kSecMatchLimitOne"))
            if value is not None:
                value=_secret(value)
                buffer=ctypes.create_string_buffer(value)
                item=self.cf.CFDataCreate(None,ctypes.cast(buffer,ctypes.c_void_p),len(value))
                ctypes.memset(buffer,0,len(value))
                if not item:
                    raise VaultError("keychain_allocation_failed")
                owned.append(item);put("kSecValueData",item)
            return query
        except BaseException:
            self.cf.CFRelease(query)
            raise
        finally:
            for item in owned:
                self.cf.CFRelease(item)

    def put(self,value):
        reference="rsecret_"+uuid.uuid4().hex
        query=self._query(reference,value=value)
        try:
            if self.sec.SecItemAdd(query,None)!=0:
                raise VaultError("keychain_write_denied_without_interaction")
            return reference
        finally:
            self.cf.CFRelease(query)

    def get(self,reference):
        query=self._query(reference,read=True)
        result=ctypes.c_void_p()
        try:
            if self.sec.SecItemCopyMatching(query,ctypes.byref(result))!=0 or not result.value:
                raise VaultError("keychain_read_denied_without_interaction")
            length=self.cf.CFDataGetLength(result)
            if not 1<=length<=2048:
                raise VaultError("credential_size_invalid")
            return ctypes.string_at(self.cf.CFDataGetBytePtr(result),length)
        finally:
            if result.value:
                self.cf.CFRelease(result)
            self.cf.CFRelease(query)

    def delete(self,reference):
        query=self._query(reference)
        try:
            if self.sec.SecItemDelete(query) not in {0,-25300}:  # errSecItemNotFound
                raise VaultError("keychain_delete_denied_without_interaction")
        finally:
            self.cf.CFRelease(query)


def native_vault(namespace="Runner.Universal"):
    if sys.platform=="win32":
        return WindowsCredentialVault(namespace)
    if sys.platform=="darwin":
        return MacOSKeychainVault(namespace)
    if sys.platform.startswith("linux"):
        return SecretServiceVault(namespace)
    raise VaultError("native_secret_store_unsupported")
