void print_authorityKeyIdentifier(x509_extension * pX)
{
   char * pData = (char *)  pX -> value.data;
   int length;

   length = pX -> value.length;
   printf("x509_ext_authorityKeyIdentifier\n");
   if (*pData  == 0x30) // asn 1 encoding
    {
      // char l ;
      length         = *(pData+1) ; // the length field
      // length = l;
      // length = (int) l;
      printf("print AKI length2  %u\n",length);
      printHex(stdout,pData+2,length);
    }
    else
    {
            printf("Not ASN encoded\n");
            printHex(stdout,pData,length);
    }
}





