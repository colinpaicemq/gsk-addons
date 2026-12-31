// include  <print.h>
/*

https://www.rfc-editor.org/info/rfc5652/#page-18

 EnvelopedData ::= SEQUENCE {
        version CMSVersion,
       < originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,> not with CMS version = 0
        recipientInfos RecipientInfos,
        encryptedContentInfo EncryptedContentInfo,
        <unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL> absent if cms version = 0
         }

      OriginatorInfo ::= SEQUENCE {
        certs [0] IMPLICIT CertificateSet OPTIONAL,
        crls [1] IMPLICIT RevocationInfoChoices OPTIONAL }

      RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo

_________________________________

What optional fields are present?
...
IF (originatorInfo is absent) AND
   (unprotectedAttrs is absent) AND
   (all RecipientInfo structures are version 0)
THEN version is 0
ELSE version is 2

We have version = 0.  So originatorInfo is absent and unprotectedAttrs is absent

*/

//
//  The data is
//     Sequence 
//       INT
//       SEQ 
//         SEQ
//           SET etc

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

#include <gsi.h>
char * recipientInfo(char * pInData) // , int length)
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
        //printf("%s  %d getInteger %d\n",__FILE__,__LINE__,iValue);
        // the value is 0
        //  ktri KeyTransRecipientInfo,
        // dont do anything with the value 
        
        postInteger = pData;
        gsi gsi2(pData);
        // printf("   Issuer %s Serial:",pIssuer);
        std::cout << "Issuer:Serial:"; 
        std::cout<< gsi2.getIssuer() ; // << gsi.getSerial();
        std::cout<< ":"  << gsi2.getSerial() << "\n" ; 
        pData = gsi2.after();
        #ifdef delete
       printf("???????????????????????????????????????????????????????\n");
        checkAndGetNext(SEQUENCE,pData,&l1);

            // points past the header... so we need to adjust it
            int lsi;
            lsi = pData + l1 - postInteger;  
            printf("%s %d lsi %d\n",__FILE__,__LINE__,lsi);

            get_signer_identifier(postInteger,lsi);  /* does not update pointers*/
        // point over the signer identification
        pData = postInteger + lsi;
        #endif
        KeyEncryptionAlgorithmIdentifier kai(pData);
        std::cout <<"Key Encryption Algorithm Identifier:" << kai.value() << "\n";
        #ifdef no
                pData = checkAndGetNext(SEQUENCE,pData,&l1); // was pData
                    // data like rsaEncryption 
                    checkAndGetNext(OID,pData,&l1); 
                    pData = printOID(pData,&l1); // returns the char after the data
        #endif
    return kai.after();
}

// Note.  You cannot use gsk_read_enveloped_data_msg() to extract information from
// the data because you have to pass in valid and matching certificates - which we do 
// not know.... that's the whole point of writing this code.
char* read_Encrypted(gsk_buffer pInData)// , gsk_oid * oid)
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
    pData = (char *) pInData.data;   
    // we neede to process the header to skip over it
    // header:
    {
        checkAndGetNext(SEQUENCE,pData,&l1);
            checkAndGetNext(OID,pData,&l1); // eg pkcs7-envelopedData 
            pData += l1;
            checkAndGetNext(CONTEXT,pData,&l1);
        checkAndGetNext(SEQUENCE,pData,&l1);  // cms_version
            checkType(INTEGER) 
            pData = getInteger(pData,&iValue); 
    }
    
    // after the header is 
    // page https://www.rfc-editor.org/info/rfc5652/#page-29
    // if version > 0   there is originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
    ///
    //  recipientInfos RecipientInfos,
    //  
    checkAndGetNext(SET,pData,&l1); 
    // there can be more than one recipient so need to loop over them
    pEnd = pData + l1; // past the set
            //
            // recipientInfos
            //

            // for each recipient

            while (pData < pEnd)
            {
                iLoop ++;
                printf("\n>>> recipientInfo %d\n",iLoop);  
                pp = pData;
                checkAndGetNext(SEQUENCE,pData,&l1);
                pData += l1; // find the end of the sequence
                pData = recipientInfo(pp) ; //,pData - pp); // length of all of it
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

        printf("Content type:"); // eg pkcs7-signedData 
        checkAndGetNext(OID,pData,&l1); 
        pData = printOID(pData,&l1); // returns the char after the data
        
        // display data like pkcs7-signedData 
        checkAndGetNext(SEQUENCE,pData,&l1);
        printf("  encryptedContentInfo: ");  
        printf("contentEncryptionAlgorithm:  "); // eg aes-128-cbc 
            checkAndGetNext(OID,pData,&l1); 
            // printHex(stdout,pData,l1);
            pData = printOID(pData,&l1); // returns the char after the data
           // printf("....\n");
    return 0;                                                                                                       
}

