'
'  Copyright (C) 2019-2022 Bruce A Henderson
'
'  This software is provided 'as-is', without any express or implied
'  warranty.  In no event will the authors be held liable for any damages
'  arising from the use of this software.
'
'  Permission is granted to anyone to use this software for any purpose,
'  including commercial applications, and to alter it and redistribute it
'  freely, subject to the following restrictions:
'
'  1. The origin of this software must not be misrepresented; you must not
'     claim that you wrote the original software. If you use this software
'     in a product, an acknowledgment in the product documentation would be
'     appreciated but is not required.
'  2. Altered source versions must be plainly marked as such, and must not be
'     misrepresented as being the original software.
'  3. This notice may not be removed or altered from any source distribution.
'
SuperStrict

Rem
bbdoc: Message Digests and hashes.
End Rem
Module Crypto.Digest

Import "common.bmx"

Rem
bbdoc: Gets a digest of the specified @name.
about: A #TNoSuchAlgorithmException is thrown if the requested digest is not available.
End Rem
Function GetMessageDigest:TMessageDigest(name:String)
	Local d:TMessageDigest
	Local register:TDigestRegister=digest_registry

	While register
		d=register.GetDigest(name)
		If d Exit
		register = register._succ
	Wend

	If Not d Then
		Throw New TNoSuchAlgorithmException("Digest not available : " + name)
	End If
	Return d
End Function

Rem
bbdoc: Returns a list of all currently registered digests.
about: The returned digest names can be used with #GetMessageDigest to get a #TMessageDigest instance.
End Rem
Function ListDigests:TList()

	Local list:TList = New TList

	Local register:TDigestRegister=digest_registry

	While register
		Local sp:String[] = register.ToString().Split(",")
		For Local digest:String = EachIn sp
			list.AddLast(digest.Trim())
		Next
		register = register._succ
	Wend

	list.Sort()
	
	Return list
End Function

Rem
bbdoc: An abstract base type for message digest implementations.
End Rem
Type TMessageDigest

	Field digestPtr:Byte Ptr
	
	Method Update:Int(data:Byte Ptr, dataLen:Int) Abstract
	Method Finish:Int(digest:Byte[]) Abstract
	Method OutBytes:Int() Abstract

	Rem
	bbdoc: Calculates a digest for the given #String input @data.
	returns: A #String representation of the digest.
	End Rem
	Method Digest:String(data:String)
		Return BytesToHex(DigestBytes(data))
	End Method

	Rem
	bbdoc: Calculates a digest for the given #TStream input @stream.
	returns: A #String representation of the digest.
	End Rem
	Method Digest:String(stream:TStream)
		Return BytesToHex(DigestBytes(stream))
	End Method
	
	Rem
	bbdoc: Calculates a digest for the given #String input @data.
	returns: A byte array representation of the digest.
	End Rem
	Method DigestBytes:Byte[](data:String)
		Local length:Size_T
		Local buf:Byte Ptr = data.ToUTF8String(length)
		Try
			If length > 2147483647:Size_T Then IllegalArgumentError "Digest input exceeds the supported size."
			Update(buf, Int(length))
			Local res:Byte[OutBytes()]
			Finish(res)
			Return res
		Finally
			MemFree(buf)
		End Try
	End Method

	Rem
	bbdoc: Calculates a digest for the given #TStream input @stream.
	returns: A bytes array representation of the digest.
	End Rem
	Method DigestBytes:Byte[](stream:TStream)
		If Not stream Then IllegalArgumentError "Digest requires a stream."
		Local buf:Byte[8192]
		
		Local bytesRead:Long
		Repeat
			bytesRead = stream.Read(buf, buf.length)
			If bytesRead < 0 Or bytesRead > buf.length Then Return Null
			If bytesRead > 0 Then
				Update(buf, Int(bytesRead))
			End If
		Until bytesRead <= 0

		If Not bytesRead Then
			Local res:Byte[OutBytes()]
			Finish(res)
			Return res
		End If
		
		Return Null
	End Method

	Method Delete()
		If digestPtr Then
			bmx_digest_free(digestPtr)
			digestPtr = Null
		End If
	End Method

End Type

Rem
bbdoc: Returns a hex representation of #Byte array @bytes.
End Rem
Function BytesToHex:String(bytes:Byte[], uppercase:Int = False)
	Return bmx_digest_bytes_to_hex(bytes, bytes.length, uppercase)
End Function

Rem
bbdoc: Returns a hex representation of @size @bytes.
End Rem
Function BytesToHex:String(bytes:Byte Ptr, size:Int, uppercase:Int = False)
	Return bmx_digest_bytes_to_hex(bytes, size, uppercase)
End Function

Private

Global digest_registry:TDigestRegister

Public

Rem
bbdoc: A register of available message digests and cryptographic functions.
about: This can be extended to add new digests to the register.
End Rem
Type TDigestRegister
	Field _succ:TDigestRegister
	
	Method New()
		_succ=digest_registry
		digest_registry=Self
	End Method
	
	Rem
	bbdoc: Gets an instance of a messages digest.
	returns: The message digest or #Null if one of the given name does not exist.
	about: This method must be implemented by extending types.
	End Rem
	Method GetDigest:TMessageDigest( name:String ) Abstract
	
End Type
