//  Various print utilities
#ifndef PRINTSAN
#define PRINTSAN
char *  subjectAltName(char * pIn) // ,char * pBuffer, int lBuffer)
{
    char * pData = pIn;
    char * pBuffer = &ccpBuffer[0];
    int l1;
    int printOffset = 0;
    sprintf(pBuffer,"Error doing subjectAltName");
    pData = checkAndGetNext(SEQUENCE,pData,&l1); 
    char * pEnd = pData + l1;
    char * p;
    for (pData  = pData;pData < pEnd;)
    {
        if (*pData == DNS ) // DNS string
        {
            checkAndGetNext(DNS,pData,&l1);
            // p = pData;
            A2E(pData,l1); // convert from ASCII to EBCDIC
            printOffset += sprintf(pBuffer+printOffset,"DNS: %*.*s ",l1,l1,pData);
            pData = pData+ l1;
        }  
        if (*pData == IPADDRESS)
        {
            checkAndGetNext(IPADDRESS,pData,&l1);
            p = pData;
 
            //if ( *(p+1) == 0x04 ) // ip v4 
            if (l1 == 4) // ipv4
            {
                int n1,n2,n3,n4;
                n1 = * p;
                n2 = * (p+1);
                n3 = * (p+2);
                n4 = * (p+3);  
                printOffset += sprintf(pBuffer+printOffset,"IP:%u.%u.%u.%u\n",n1,n2,n3,n4);
            } 
            else 
            if (l1 == 16) // ipv6
            {
              unsigned short int n[8]; // 8 half words
              memcpy(&n[0],p,16); 
              printOffset += sprintf(pBuffer+printOffset,"IPV6:%4.4x:%4.4x:%4.4x:%4.4x:%4.4x:%4.4x:%4.4x:%4.4x ",
                n[0],n[1],n[2],n[3],n[4],n[5],n[6],n[7]);
              }    
            else
            {
                printOffset += sprintf(pBuffer+printOffset,"Unknown IP address ");
               
            } 
            pData += l1;
        }
        else 
        {
            printOffset += sprintf(pBuffer+printOffset,"Unknown subjectAltName ");   
            printf("Unknown subjectAltName\n");
            printHex(stdout,pData,l1);
        }

    }
    return &ccpBuffer[0];
}
char *  printSubjectAltName(char * pIn)
{
    printf("x509_ext_subjectAltName\n");
    char * pData = pIn;
    int l1;
    pData = checkAndGetNext(SEQUENCE,pData,&l1); 
    char * pEnd = pData + l1;
    char * p;
    for (pData  = pData;pData < pEnd;)
    {
        if (*pData == DNS ) // DNS string
        {
            checkAndGetNext(DNS,pData,&l1);
            // p = pData;
            A2E(pData,l1); // convert from ASCII to EBCDIC
            printf("DNS: %*.*s\n",l1,l1,pData);
            pData = pData+ l1;
        }  
        if (*pData == IPADDRESS)
        {
            checkAndGetNext(IPADDRESS,pData,&l1);
            p = pData;
            int n1,n2,n3,n4;
            n1 = * p;
            n2 = * (p+1);
            n3 = * (p+2);
            n4 = * (p+3);
            //if ( *(p+1) == 0x04 ) // ip v4 
            if (l1 == 4) // ipv4
              printf("IP:%u.%u.%u.%u\n",n1,n2,n3,n4);
            else 
            if (l1 == 16) // ipv6
            {
              unsigned short int n[8]; // 8 half words
              memcpy(&n[0],p,16); 
              printf("IPV6:%4.4x:%4.4x:%4.4x:%4.4x:%4.4x:%4.4x:%4.4x:%4.4x\n",
                n[0],n[1],n[2],n[3],n[4],n[5],n[6],n[7]);
              }    
            else
            {
                printf("Unknown IP address\n");
                printHex(stdout,pData,l1);
            }    

            pData += l1;


        }
        else 
        {
               printf("Unknown subjectAltName\n");
                printHex(stdout,pData,l1);
        }

    }
    return pData;
}
#endif