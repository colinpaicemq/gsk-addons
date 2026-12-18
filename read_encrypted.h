// include  <print.h>
/*

https://www.rfc-editor.org/info/rfc5652/#page-18

 EnvelopedData ::= SEQUENCE {
        version CMSVersion,
        originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
        recipientInfos RecipientInfos,
        encryptedContentInfo EncryptedContentInfo,
        unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }

      OriginatorInfo ::= SEQUENCE {
        certs [0] IMPLICIT CertificateSet OPTIONAL,
        crls [1] IMPLICIT RevocationInfoChoices OPTIONAL }

      RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo

*/

//
//  The data is
//     Sequence 
//       INT
//       SEQ 
//         SEQ
//           SET etc

char * recipientInfo(char * pInData, int length)
{
    int l1;  
    char * pData  = pInData; 
    char * pEnd ;
    int iValue;
    char * postInteger;
    
    checkAndGetNext(SEQUENCE,pData,&l1); 
    pEnd = pData + l1;  
        
    checkType(INTEGER); 
    pData = getInteger(pData,&iValue); 
    // dont do anything with the value 
     
    postInteger = pData;
    checkAndGetNext(SEQUENCE,pData,&l1);

    // points past the header... so we need to adjust it
    int lsi;
    lsi = pData + l1 - postInteger;  

    get_signer_identifier(postInteger,lsi, "READ_ENC");  /* does not update pointers*/
    pData = postInteger + lsi;

    pData = checkAndGetNext(SEQUENCE,pData,&l1); // was pData

    
    checkAndGetNext(OID,pData,&l1); 
    pData = printOID(pData,&l1); // returns the char after the data

    return pEnd;
}


// originatorInfo is missing with version 1

// So do recipientInfos
//   RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo
/*
RecipientInfo ::= CHOICE {
    ktri KeyTransRecipientInfo,
    kari [1] KeyAgreeRecipientInfo,
    kekri [2] KEKRecipientInfo,
    pwri [3] PasswordRecipientinfo,
    ori [4] OtherRecipientInfo }

    KeyTransRecipientInfo ::= SEQUENCE {
    version CMSVersion,  -- always set to 0 or 2
    rid RecipientIdentifier,
    keyEncryptionAlgorithm KeyEncryptionAlgorithmIdentifier,
    encryptedKey EncryptedKey }

*/

// Note.  You cannot use gsk_read_enveloped_data_msg() to extract information from
// the data because you have to pass in valid and matching certificates - which we do 
// not know.... that's the whole point of writing this code.
char* read_Encrypted(gsk_buffer pInData, gsk_oid * oid,  int * cms_version)
{
    printf("....read_encrypted\n"); 
    int l1;
    char * pData;
    char * pEnd;
    char * pp ;
    int iLoop = 0;
   //int version= 0;
    int iValue;
    //
    // DO THE HEADERs
    pData = pInData.data;   

  
    checkAndGetNext(SEQUENCE,pData,&l1);
    checkAndGetNext(OID,pData,&l1); 
    pData += l1;
    checkAndGetNext(CONTEXT,pData,&l1);
    checkAndGetNext(SEQUENCE,pData,&l1);
    checkType(INTEGER) 
    pData = getInteger(pData,&iValue); 


    
    // after the header is 
    // page https://www.rfc-editor.org/info/rfc5652/#page-29
    // if version > 0   there is originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
    ///
    //  recipientInfos RecipientInfos,
    //  
    checkAndGetNext(SET,pData,&l1); 
    pEnd = pData + l1; // past the set
    //
    // recipientInfos
    //

    // for each recipient

    while (pData < pEnd)
    {
        iLoop ++;
        printf(">>> recipientInfo %d\n",iLoop);  
        pp = pData;
        checkAndGetNext(SEQUENCE,pData,&l1);
        pData += l1; // find the end of the sequence
        pData = recipientInfo(pp,pData - pp); // length of all of it
    }
    // after loop

    /*
    EncryptedContentInfo ::= SEQUENCE {
        contentType ContentType,
        contentEncryptionAlgorithm ContentEncryptionAlgorithmIdentifier,
        encryptedContent [0] IMPLICIT EncryptedContent OPTIONAL }
    */
    // display data like rsaEncryption 
    printf("\n  encryptedContentInfo: ");   
    checkAndGetNext(SEQUENCE,pData,&l1);

    printf("Content type:");
    checkAndGetNext(OID,pData,&l1); 
    pData = printOID(pData,&l1); // returns the char after the data
    
    // display data like pkcs7-signedData 
    checkAndGetNext(SEQUENCE,pData,&l1);
    printf("  encryptedContentInfo: ");  
    printf("contentEncryptionAlgorithm:");
    checkAndGetNext(OID,pData,&l1); 
    pData = printOID(pData,&l1); // returns the char after the data
    return 0;                                                                                                       
}

