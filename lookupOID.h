char * extractOID(char * pData,int lData, char * buffer)
{
   #include <OIDS.h>
   char myBuffer[50];
   //char c;
   //char * returned = buffer;
   int printOffset = 0;
   //char * pNext;
   //pNext = pData;
   int length;
   //c = * pData;
    char * pEnd;
   length = lData;
   pEnd = pData + length;

   //
   // convert the hex string to a printable
   //
   //  the first byte is special
   int i1,i2;
   if  (( * pData) <= 39)
   {
      i1 = 0;i2 = *pData;
   }
   else if  (( * pData) <= 79)
   {
         i1 = 1;i2 = (*pData) - 40; 
   }
   else
   {
      i1 = 2;i2 = (*pData) - 80;        
   }
   printOffset += sprintf(myBuffer+printOffset,"%u.%u.\0",i1,i2);
   // now the rest of the data. Some values are > 1 bytes long
   pData ++; 
   while (pData < pEnd)
   {
      int value = 0;
      
      while ( *pData > 127) //top bit is on so a long field
      {
        value +=( * pData) & 0x7f; 
        value = value * 128 ; /// shift it 
        pData ++;
      } 
      value += * pData;
      // printf("Value is %u\n",value);
      printOffset += sprintf(myBuffer+printOffset,"%u.\0",value);
      pData ++; 
      // printHex(stdout,buffer,printOffset);
   }
   * (myBuffer+printOffset-1) = 0; // remove the trailing ,

   int nOIDS;
   nOIDS = sizeof(OIDS)/sizeof(OIDS[0]);
   int iOIDS;
   for (iOIDS =0 ; iOIDS< nOIDS;iOIDS++)
   {
      //int cc;
      //cc =  strcmp(OIDS[iOIDS].value,buffer);
      //printf("compare %s %s %u\n",OIDS[iOIDS].value,buffer,cc);
      if (strcmp(OIDS[iOIDS].value,myBuffer) == 0)
      {
         //returned = OIDS[iOIDS].name;
         strcpy(OIDS[iOIDS].name,buffer);
         break;
      }
   } 
   if (iOIDS > nOIDS ) // not found
   strncpy(buffer,myBuffer,sizeof(myBuffer));
  //  return returned;
   return pData;
}

