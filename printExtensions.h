//  Various print utilities
#ifndef PRINTExtensions
#define PRINTExtensions
#include <subjectAltName.h>

#define addText(a)   printOffset += sprintf(pBuffer+printOffset,a);



char *  ext_subjectKeyIdentifier( char * pData) // , char * pBuffer, int lBuffer)
{
    char * pBuffer = &ccpBuffer[0];
    int l1;
    // *label =  "x509_ext_subjectKeyIdentifier";
    pData = checkAndGetNext(OCTET,pData,&l1); 

    pBuffer  =bufferHexLine(pData,l1);
                 //        pBuffer,
                 //     lBuffer);
    return pBuffer;                       
}


int  ext_keyUsage( x509_extension * ext, char * pBuffer) // , int lBuffer)
{
    // Data is type,length, field 
    // the top byte of the field data is how many bits are ignored in the last byte
    // So let's skip over this
    
    // x509_extensions * pXE;
    // pXE = & ptbsCbertificate. extensions;
    // int i;
    char keyUsage;
    char keyUsage2;
    keyUsage = 0;
    // x509_extension * x;
    int printOffset = 0;
    int length;
    // int l1; // length of data returned
    memcpy(&keyUsage,  ext -> value.data+3,1); // over the T,L,ignore bits field
    memcpy(&keyUsage2, ext -> value.data+4,1); // possible part 2

    //printf("Keyusage %2.2x\n", keyUsage);
    // https://www.rfc-editor.org/rfc/rfc5280.txt
    if ( keyUsage & 0x80) // printf("Digital Signature, ");
        addText("Digital Signature, ") 
    if ( keyUsage & 0x40) addText("Non Repudiation, ");

    if ( keyUsage & 0x20) addText("Key Encipherment, ");
    if ( keyUsage & 0x10) addText("Data Encipherphement, ");
    if ( keyUsage & 0x08) addText("KeyAgreement, ");
    if ( keyUsage & 0x04) addText("KeyCertSign, ");
    if ( keyUsage & 0x02) addText("CRLSign, "); // only
    if ( keyUsage & 0x01) addText("EncryptOnly, "); // only
    if (length > 1)
    {
        if ( keyUsage2 & 0x80) addText("DecryptOnly, ");
    } 
    // printf(" %s\n",pBuffer);         
}            

// get extension ....  n and return the type and the value
// if N > number of extensions then return code > 0
int getExtension(int n, x509_certificate *   pX509, char ** label, char * pBuffer,int lBuffer)
{
    int i;
   //  x509_extension *ext;
    x509_extensions * pXE = & pX509 -> tbsCertificate.extensions;
    // x = pXE -> extensions;
    // printf("extension\n");
    // printf(">>>>>>  %d %d\n",n,pXE-> count);
    if (n >= pXE -> count ) 
        return 4 ; // no more

    for (i  = 0;i < pXE -> count; i ++)
    {        
        // loop around until we reach the number
        if (i != n)
          continue;
        // int rc = 0;
        int printOffset = 0;
        int l1; // length of data returned
        int v = pXE -> extensions[i].type;
        char * pData = (char * ) pXE ->  extensions[i].value.data;
        int length =             pXE ->  extensions[i].value.length;
        // printHex(stdout,&pXE -> extensions[i],sizeof(pXE -> extensions[i]));
        // printOffset += sprintf(pBuffer+printOffset,"Critical\0");
        // printf("\nextension number %i value %i ",i,v);
        if ( pXE -> extensions[i].critical)
           addText("Critical, ") 
        else 
           addText("Not Critical, ") 
  
        if (v == x509_ext_keyUsage  )
        {
            // printf("====%s %d == in extkeyusage\n",__FILE__,__LINE__); 
            * label = "x509_ext_keyUsage";
            ext_keyUsage(& pXE ->  extensions[i],pBuffer+printOffset);              
        }

        else
        if( v == x509_ext_subjectKeyIdentifier )
        {
            *label =  "x509_ext_subjectKeyIdentifier";
            // ext_subjectKeyIdentifier(pData,lData,pBuffer,lBuffer)
            if (*pData != OCTET)  
            {   
                printf(" File %s line %d: Expected %s %2.2x \n",__FILE__,__LINE__,"OCTET",pData);
                printHex(stdout,pData,16); 
                return   4;
            } 
            pData = getLength(pData,&l1);
            //printf("FILE: %s %d %d\n",__FILE__,__LINE__,l1);
            bufferHexLine(pData,l1);
                        //   pBuffer,
                        //   lBuffer);
            strcat(pBuffer,&ccpBuffer[0]);            

        }
        else
        if( v == x509_ext_subjectAltName    ) 
            {
                *label =  "x509_ext_subjectAltName";
            subjectAltName(pData); //, pBuffer);
           // printSubjectAltName(pData);
            }   

        else
        if( v == x509_ext_basicConstraints    )
        {
            * label = "x509_ext_basicConstraints";
            if (*pData != SEQUENCE)  
            {   
                printf(" File %s line %d: Expected %s %2.2x \n",__FILE__,__LINE__,"SEQUENCE",pData);
                printHex(stdout,pData,16); 
                return   4;
            } 
            pData = getLength(pData,&l1);
            
            if (* pData != 0x00)
              strcpy(pBuffer,"Flagged as CA");
            else
              strcpy(pBuffer,"Not flagged as CA");
            //printHexLine(pData,l1);
            /*
              if the length of the data > 1 then the value following is 
              pathLenConstraint       INTEGER (0..MAX) OPTIONAL }
              it seems to be 0xff which is 255.
            */
            pData += l1;
        }

        else
        if( v == x509_ext_unknown     ) // this is a string comment
        {
            //  printf("x509_ext_unknown    \n");
            * label = "NSComment";
            if ( * pData == IIA5String)  
            {
               pData = getLength(pData,&l1); 
               // printHex(stdout,pData,l1);
            //  checkAndGetNext(IIA5String,pData,&l1);
            // printHex(stdout,pData,l1+16);
              A2E(pData,l1); // convert from ASCII to EBCDIC
              *(pData + l1) = 0;// set terminating null
              // printf("?????   copy databack \n");
              strncpy(pBuffer,pData,lBuffer);
              // printf("%*.*s\n",l1,l1,pData);
            }
            else
            {
              printHex(stdout, pData, length );
              strcpy(pBuffer,"Bad x509_ext_unknown");
            }
        }
  
        else 
        if( v == x509_ext_authorityKeyIdentifier    )
        {
            * label = "x509_ext_authorityKeyIdentifier ";           
            pData = checkAndGetNextRC4(SEQUENCE,pData,&l1); 
            pData = checkAndGetNextRC4(OPTIONAL,pData,&l1); 
            bufferHexLine(pData,l1);
                     //      pBuffer,
                     //      lBuffer);
            //printHexLine(pData,l1);
            strcat(pBuffer,&ccpBuffer[0]);  
            pData += l1; 
           //  printf("\n"); // a space after it      
        }
            #ifdef delete  
        else
        if( v == x509_ext_extKeyUsage   )
        {
            // printf("x509_ext_extKeyUsage  \n");
            pData = checkAndGetNext(SEQUENCE,pData,&l1); 
            char * pEnd = pData + l1;
            if ( * pData == OID) //  x509_ext_unknown 
            while(pData < pEnd)
            {               
                checkAndGetNext(OID,pData,&l1); 
                pData = printOID(pData,&l1); // returns the char after the data
            }
            printf("\n"); // a space after it      
        }
        #endif
        else
        {
            printf("Not ANS.1 encoded. Type %d\n",v);
            printHex(stdout,  pData,length);
            * label = "To Be ADDED";
            strcpy(pBuffer,"TO BE ADDED");
        }
    }
    return 0;
}



#endif