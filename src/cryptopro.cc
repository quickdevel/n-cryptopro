#include "cryptopro.h"

Napi::Value GetCertificates(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  if (info.Length() < 1 || !info[0].IsString()) {
    HandleArgumentError(env, "Store name (string) expected");
    return env.Undefined();
  }
  Napi::String nsStoreName = info[0].ToString();

  StoreHandle store;
  store.h = CertOpenSystemStore(0, nsStoreName.Utf8Value().c_str());
  if (!store.h) {
    HandleError(env, "Error on CertOpenStore");
    return env.Undefined();
  }

  Napi::Array nCertificates = Napi::Array::New(env);

  uint32_t index = 0;
  PCCERT_CONTEXT pCertContext = NULL;
  while ((pCertContext = CertEnumCertificatesInStore(store.h, pCertContext)) != NULL) {
    nCertificates[index++] = Certificate::FromContext(env, CertDuplicateCertificateContext(pCertContext));
  }

  return nCertificates;
}

Napi::Value GetCertificateFromBuffer(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  if (info.Length() < 1 || !info[0].IsBuffer()) {
    HandleArgumentError(env, "Certificate (Buffer) expected");
    return env.Undefined();
  }
  Napi::Buffer<uint8_t> nbCertificate = info[0].As<Napi::Buffer<uint8_t>>();

  return Certificate::FromBuffer(env, nbCertificate);
}

// OID алгоритмов открытого ключа
static const char *kOidGostR3410_2001 = "1.2.643.2.2.19";
static const char *kOidGostR3410_2012_512 = "1.2.643.7.1.1.1.2";

static DWORD ProviderTypeForCertificate(PCCERT_CONTEXT pCertContext) {
  const char *szOid = pCertContext->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId;
  if (szOid && strcmp(szOid, kOidGostR3410_2012_512) == 0) {
    return PROV_GOST_2012_512;
  }
  if (szOid && strcmp(szOid, kOidGostR3410_2001) == 0) {
    return PROV_GOST_2001_DH;
  }
  return PROV_GOST_2012_256;
}

static bool GetAlgIdArgument(Napi::Env env, Napi::Value value, ALG_ID *pAlgId) {
  if (!value.IsString()) {
    HandleArgumentError(env, "Algorithm OID (string) expected");
    return false;
  }

  *pAlgId = CertOIDToAlgId(value.As<Napi::String>().Utf8Value().c_str());
  if (!*pAlgId) {
    HandleArgumentError(env, "Unknown algorithm OID");
    return false;
  }

  return true;
}

// Создаёт объект хэша и устанавливает его значение, предварительно проверив длину
static bool CreateHashWithValue(Napi::Env env, HCRYPTPROV hCryptProv, ALG_ID algId, Napi::Buffer<uint8_t> nbHash, HashHandle &hash) {
  if (!CryptCreateHash(hCryptProv, algId, 0, 0, &hash.h)) {
    HandleError(env, "Error on CryptCreateHash");
    return false;
  }

  DWORD dwHashSize = 0;
  DWORD dwHashSizeLength = sizeof(dwHashSize);
  if (!CryptGetHashParam(hash.h, HP_HASHSIZE, (BYTE *)&dwHashSize, &dwHashSizeLength, 0)) {
    HandleError(env, "Error on CryptGetHashParam:HP_HASHSIZE");
    return false;
  }

  if (nbHash.Length() != dwHashSize) {
    HandleArgumentError(env, "Hash length does not match the algorithm");
    return false;
  }

  if (!CryptSetHashParam(hash.h, HP_HASHVAL, nbHash.Data(), 0)) {
    HandleError(env, "Error on CryptSetHashParam");
    return false;
  }

  return true;
}

Napi::Value Hash(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  ALG_ID algId = 0;
  if (!GetAlgIdArgument(env, info[0], &algId)) {
    return env.Undefined();
  }

  if (!info[1].IsBuffer()) {
    HandleArgumentError(env, "Data (Buffer) expected");
    return env.Undefined();
  }
  Napi::Buffer<uint8_t> nbData = info[1].As<Napi::Buffer<uint8_t>>();

  ProvHandle prov;
  if (!CryptAcquireContext(&prov.h, NULL, NULL, PROV_GOST_2012_256, CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
    HandleError(env, "Error on CryptAcquireContext");
    return env.Undefined();
  }

  HashHandle hash;
  if (!CryptCreateHash(prov.h, algId, 0, 0, &hash.h)) {
    HandleError(env, "Error on CryptCreateHash");
    return env.Undefined();
  }

  if (!CryptHashData(hash.h, nbData.Data(), (DWORD)nbData.Length(), 0)) {
    HandleError(env, "Error on CryptHashData");
    return env.Undefined();
  }

  DWORD dwHashLength = 0;
  DWORD dwHashLengthSize = sizeof(dwHashLength);
  if (!CryptGetHashParam(hash.h, HP_HASHSIZE, (BYTE *)&dwHashLength, &dwHashLengthSize, 0)) {
    HandleError(env, "Error on CryptGetHashParam:HP_HASHSIZE");
    return env.Undefined();
  }

  Napi::Buffer<uint8_t> nbHash = Napi::Buffer<uint8_t>::New(env, dwHashLength);
  if (!CryptGetHashParam(hash.h, HP_HASHVAL, nbHash.Data(), &dwHashLength, 0)) {
    HandleError(env, "Error on CryptGetHashParam:HP_HASHVAL");
    return env.Undefined();
  }

  return TrimBuffer(env, nbHash, dwHashLength);
}

Napi::Value SignHash(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  Certificate *nCertificate = Certificate::FromValue(info[0]);
  if (!nCertificate) {
    HandleArgumentError(env, "Certificate expected");
    return env.Undefined();
  }
  PCCERT_CONTEXT pCertContext = nCertificate->Context();

  ALG_ID algId = 0;
  if (!GetAlgIdArgument(env, info[1], &algId)) {
    return env.Undefined();
  }

  if (!info[2].IsBuffer()) {
    HandleArgumentError(env, "Hash (Buffer) expected");
    return env.Undefined();
  }
  Napi::Buffer<uint8_t> nbHash = info[2].As<Napi::Buffer<uint8_t>>();

  ProvHandle prov;
  DWORD dwKeySpec = 0;
  if (!AcquireCertificatePrivateKey(pCertContext, &prov.h, &dwKeySpec)) {
    HandleError(env, "Error on CryptAcquireCertificatePrivateKey");
    return env.Undefined();
  }

  HashHandle hash;
  if (!CreateHashWithValue(env, prov.h, algId, nbHash, hash)) {
    return env.Undefined();
  }

  DWORD dwSignatureLength = 0;
  if (!CryptSignHash(hash.h, dwKeySpec, NULL, 0, NULL, &dwSignatureLength)) {
    HandleError(env, "Error on CryptSignHash:1");
    return env.Undefined();
  }

  Napi::Buffer<uint8_t> nbSignature = Napi::Buffer<uint8_t>::New(env, dwSignatureLength);
  if (!CryptSignHash(hash.h, dwKeySpec, NULL, 0, nbSignature.Data(), &dwSignatureLength)) {
    HandleError(env, "Error on CryptSignHash:2");
    return env.Undefined();
  }

  return TrimBuffer(env, nbSignature, dwSignatureLength);
}

Napi::Value VerifyHashSignature(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  Certificate *nCertificate = Certificate::FromValue(info[0]);
  if (!nCertificate) {
    HandleArgumentError(env, "Certificate expected");
    return env.Undefined();
  }
  PCCERT_CONTEXT pCertContext = nCertificate->Context();

  ALG_ID algId = 0;
  if (!GetAlgIdArgument(env, info[1], &algId)) {
    return env.Undefined();
  }

  if (!info[2].IsBuffer()) {
    HandleArgumentError(env, "Hash (Buffer) expected");
    return env.Undefined();
  }
  Napi::Buffer<uint8_t> nbHash = info[2].As<Napi::Buffer<uint8_t>>();

  if (!info[3].IsBuffer()) {
    HandleArgumentError(env, "Signature (Buffer) expected");
    return env.Undefined();
  }
  Napi::Buffer<uint8_t> nbSignature = info[3].As<Napi::Buffer<uint8_t>>();

  // Для проверки подписи закрытый ключ не нужен - используем контекст без контейнера
  ProvHandle prov;
  if (!CryptAcquireContext(&prov.h, NULL, NULL, ProviderTypeForCertificate(pCertContext), CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
    HandleError(env, "Error on CryptAcquireContext");
    return env.Undefined();
  }

  HashHandle hash;
  if (!CreateHashWithValue(env, prov.h, algId, nbHash, hash)) {
    return env.Undefined();
  }

  KeyHandle pubKey;
  if (!CryptImportPublicKeyInfo(prov.h, pCertContext->dwCertEncodingType, &pCertContext->pCertInfo->SubjectPublicKeyInfo, &pubKey.h)) {
    HandleError(env, "Error on CryptImportPublicKeyInfo");
    return env.Undefined();
  }

  bool bResult = CryptVerifySignature(hash.h, nbSignature.Data(), (DWORD)nbSignature.Length(), pubKey.h, NULL, 0);

  return Napi::Boolean::New(env, bResult);
}

Napi::Value EncryptMessage(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  Certificate *nCertificate = Certificate::FromValue(info[0]);
  if (!nCertificate) {
    HandleArgumentError(env, "Certificate expected");
    return env.Undefined();
  }
  PCCERT_CONTEXT pCertContext = nCertificate->Context();

  if (!info[1].IsBuffer()) {
    HandleArgumentError(env, "Message (Buffer) expected");
    return env.Undefined();
  }
  Napi::Buffer<uint8_t> nbMessage = info[1].As<Napi::Buffer<uint8_t>>();

  CRYPT_ENCRYPT_MESSAGE_PARA cryptEncryptMessagePara;
  memset(&cryptEncryptMessagePara, 0, sizeof(CRYPT_ENCRYPT_MESSAGE_PARA));
  cryptEncryptMessagePara.cbSize =  sizeof(cryptEncryptMessagePara);
  cryptEncryptMessagePara.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
  cryptEncryptMessagePara.ContentEncryptionAlgorithm.pszObjId = const_cast<LPSTR>(szOID_CP_GOST_28147);

  DWORD dwEncryptedMessageLength = 0;
  if (!CryptEncryptMessage(&cryptEncryptMessagePara, 1, &pCertContext, nbMessage.Data(), (DWORD)nbMessage.Length(), NULL, &dwEncryptedMessageLength)) {
    HandleError(env, "Error on CryptEncryptMessage:1");
    return env.Undefined();
  }

  Napi::Buffer<uint8_t> nbEncryptedMessage = Napi::Buffer<uint8_t>::New(env, dwEncryptedMessageLength);
  if (!CryptEncryptMessage(&cryptEncryptMessagePara, 1, &pCertContext, nbMessage.Data(), (DWORD)nbMessage.Length(), nbEncryptedMessage.Data(), &dwEncryptedMessageLength)) {
    HandleError(env, "Error on CryptEncryptMessage:2");
    return env.Undefined();
  }

  return TrimBuffer(env, nbEncryptedMessage, dwEncryptedMessageLength);
}

Napi::Value DecryptMessage(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  if (!info[0].IsBuffer()) {
    HandleArgumentError(env, "Message (Buffer) expected");
    return env.Undefined();
  }
  Napi::Buffer<uint8_t> nbMessage = info[0].As<Napi::Buffer<uint8_t>>();

  StoreHandle store;
  store.h = CertOpenSystemStore(0, "MY");
  if (!store.h) {
    HandleError(env, "Error on CertOpenSystemStore");
    return env.Undefined();
  }

  CRYPT_DECRYPT_MESSAGE_PARA cryptDecryptMessagePara = { sizeof(cryptDecryptMessagePara) };
  cryptDecryptMessagePara.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
  cryptDecryptMessagePara.cCertStore = 1;
  cryptDecryptMessagePara.rghCertStore = &store.h;

  DWORD dwDecryptedMessageLength = 0;
  if (!CryptDecryptMessage(&cryptDecryptMessagePara, nbMessage.Data(), (DWORD)nbMessage.Length(), NULL, &dwDecryptedMessageLength, NULL)) {
    HandleError(env, "Error on CryptDecryptMessage:1");
    return env.Undefined();
  }

  CertContextHandle cert;
  Napi::Buffer<uint8_t> nbDecryptedMessage = Napi::Buffer<uint8_t>::New(env, dwDecryptedMessageLength);
  if (!CryptDecryptMessage(&cryptDecryptMessagePara, nbMessage.Data(), (DWORD)nbMessage.Length(), nbDecryptedMessage.Data(), &dwDecryptedMessageLength, &cert.h)) {
    HandleError(env, "Error on CryptDecryptMessage:2");
    return env.Undefined();
  }

  Napi::Object nResult = Napi::Object::New(env);
  nResult.Set("data", TrimBuffer(env, nbDecryptedMessage, dwDecryptedMessageLength));

  if (cert.h) {
    nResult.Set("certificate", Certificate::FromContext(env, cert.Release()));
  }

  return nResult;
}

Napi::Value SignMessage(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  Certificate *nCertificate = Certificate::FromValue(info[0]);
  if (!nCertificate) {
    HandleArgumentError(env, "Certificate expected");
    return env.Undefined();
  }
  PCCERT_CONTEXT pCertContext = nCertificate->Context();

  if (!info[1].IsBuffer()) {
    HandleArgumentError(env, "Message (Buffer) expected");
    return env.Undefined();
  }
  Napi::Buffer<uint8_t> nbMessage = info[1].As<Napi::Buffer<uint8_t>>();

  bool bIsDetached = false;
  std::string sHashAlgorithm = szOID_CP_GOST_R3411_12_256;
  if (info.Length() >= 3 && info[2].IsObject()) {
    Napi::Object nOptions = info[2].ToObject();
    if (nOptions.Get("isDetached").IsBoolean()) {
      bIsDetached = nOptions.Get("isDetached").ToBoolean();
    }
    if (nOptions.Get("hashAlgorithm").IsString()) {
      sHashAlgorithm = nOptions.Get("hashAlgorithm").ToString().Utf8Value();
    }
  }

  CRYPT_SIGN_MESSAGE_PARA cryptSignMessagePara = { sizeof(cryptSignMessagePara) };
  cryptSignMessagePara.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
  cryptSignMessagePara.pSigningCert = pCertContext;
  cryptSignMessagePara.HashAlgorithm.pszObjId = const_cast<char*>(sHashAlgorithm.c_str());

  cryptSignMessagePara.rgpMsgCert = &pCertContext;
  cryptSignMessagePara.cMsgCert = 1;

  const BYTE *tmpMessageArray[] = { nbMessage.Data() };
  DWORD tmpMessageLengthArray[] = { (DWORD)nbMessage.Length() };

  DWORD dwSignatureLength = 0;
  if (!CryptSignMessage(&cryptSignMessagePara, bIsDetached, 1, tmpMessageArray, tmpMessageLengthArray, NULL, &dwSignatureLength)) {
    HandleError(env, "Error on CryptSignMessage:1");
    return env.Undefined();
  }

  Napi::Buffer<uint8_t> nbSignature = Napi::Buffer<uint8_t>::New(env, dwSignatureLength);
  if (!CryptSignMessage(&cryptSignMessagePara, bIsDetached, 1, tmpMessageArray, tmpMessageLengthArray, nbSignature.Data(), &dwSignatureLength)) {
    HandleError(env, "Error on CryptSignMessage:2");
    return env.Undefined();
  }

  return TrimBuffer(env, nbSignature, dwSignatureLength);
}

Napi::Value VerifyMessageSignature(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  if (!info[0].IsBuffer()) {
    HandleArgumentError(env, "Message (Buffer) expected");
    return env.Undefined();
  }
  Napi::Buffer<uint8_t> nbMessage = info[0].As<Napi::Buffer<uint8_t>>();

  CRYPT_VERIFY_MESSAGE_PARA cryptVerifyMessagePara = { sizeof (CRYPT_VERIFY_MESSAGE_PARA) };
  cryptVerifyMessagePara.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

  Napi::Object nVerifyResult = Napi::Object::New(env);

  // Получение размера данных
  DWORD dwDataLength = 0;
  if (!CryptVerifyMessageSignature(&cryptVerifyMessagePara, 0, nbMessage.Data(), (DWORD)nbMessage.Length(), NULL, &dwDataLength, NULL)) {
    nVerifyResult.Set("isValid", false);
    return nVerifyResult;
  }

  // Проверка подписи и извлечение данных
  CertContextHandle cert;
  Napi::Buffer<uint8_t> nbData = Napi::Buffer<uint8_t>::New(env, dwDataLength);
  bool bIsValid = CryptVerifyMessageSignature(&cryptVerifyMessagePara, 0, nbMessage.Data(), (DWORD)nbMessage.Length(), nbData.Data(), &dwDataLength, &cert.h);

  nVerifyResult.Set("isValid", bIsValid);

  if (cert.h) {
    nVerifyResult.Set("certificate", Certificate::FromContext(env, cert.Release()));
  }

  if (bIsValid && dwDataLength > 0) {
    nVerifyResult.Set("data", TrimBuffer(env, nbData, dwDataLength));
  }

  return nVerifyResult;
}

Napi::Value VerifyDetachedMessageSignature(const Napi::CallbackInfo& info) {
  Napi::Env env = info.Env();

  if (!info[0].IsBuffer()) {
    HandleArgumentError(env, "Signature (Buffer) expected");
    return env.Undefined();
  }
  Napi::Buffer<uint8_t> nbSignature = info[0].As<Napi::Buffer<uint8_t>>();

  if (!info[1].IsBuffer()) {
    HandleArgumentError(env, "Message (Buffer) expected");
    return env.Undefined();
  }
  Napi::Buffer<uint8_t> nbMessage = info[1].As<Napi::Buffer<uint8_t>>();

  CRYPT_VERIFY_MESSAGE_PARA cryptVerifyMessagePara = { sizeof(cryptVerifyMessagePara) };
  cryptVerifyMessagePara.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

  const BYTE *tmpMessageArray[] = { nbMessage.Data() };
  DWORD tmpMessageLengthArray[] = { (DWORD)nbMessage.Length() };

  // Проверка подписи
  CertContextHandle cert;
  bool bIsValid = CryptVerifyDetachedMessageSignature(&cryptVerifyMessagePara, 0, nbSignature.Data(), (DWORD)nbSignature.Length(), 1, tmpMessageArray, tmpMessageLengthArray, &cert.h);

  Napi::Object nResult = Napi::Object::New(env);

  nResult.Set("isValid", Napi::Boolean::New(env, bIsValid));

  if (bIsValid && cert.h) {
    nResult.Set("certificate", Certificate::FromContext(env, cert.Release()));
  }

  return nResult;
}

Napi::Object InitAll(Napi::Env env, Napi::Object exports) {
  Certificate::Init(env, exports);
  Provider::Init(env, exports);
  CAdES::Init(env, exports);
  XAdES::Init(env, exports);

  exports.Set(Napi::String::New(env, "getCertificates"), Napi::Function::New(env, GetCertificates));
  exports.Set(Napi::String::New(env, "getCertificateFromBuffer"), Napi::Function::New(env, GetCertificateFromBuffer));

  exports.Set(Napi::String::New(env, "hash"), Napi::Function::New(env, Hash));
  exports.Set(Napi::String::New(env, "signHash"), Napi::Function::New(env, SignHash));
  exports.Set(Napi::String::New(env, "verifyHashSignature"), Napi::Function::New(env, VerifyHashSignature));

  exports.Set(Napi::String::New(env, "encryptMessage"), Napi::Function::New(env, EncryptMessage));
  exports.Set(Napi::String::New(env, "decryptMessage"), Napi::Function::New(env, DecryptMessage));

  exports.Set(Napi::String::New(env, "signMessage"), Napi::Function::New(env, SignMessage));
  exports.Set(Napi::String::New(env, "verifyMessageSignature"), Napi::Function::New(env, VerifyMessageSignature));
  exports.Set(Napi::String::New(env, "verifyDetachedMessageSignature"), Napi::Function::New(env, VerifyDetachedMessageSignature));

  exports.Set(Napi::String::New(env, "OID_CP_GOST_R3411"), Napi::String::New(env, szOID_CP_GOST_R3411));
  exports.Set(Napi::String::New(env, "OID_CP_GOST_R3411_12_256"), Napi::String::New(env, szOID_CP_GOST_R3411_12_256));
  exports.Set(Napi::String::New(env, "OID_CP_GOST_R3411_12_512"), Napi::String::New(env, szOID_CP_GOST_R3411_12_512));

  return exports;
}

NODE_API_MODULE(cryptopro, InitAll)
