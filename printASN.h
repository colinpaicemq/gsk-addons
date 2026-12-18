#ifndef COLINPRINTASN
#define COLINPRINTASN

#include <lookupOID.h>
char * getLength(char * pData, int * iLength)
{
  // move past the function
  pData ++;
  unsigned char c;
  c = * pData;
  int length = c;
  int l1;
  int loop;

  if (length > 128  ) // then complex length field
  {
     l1 = *pData & 0x7f ;//b remove the top bit
     length = 0;
     pData ++; // move over der length

     for (loop = 0; loop < l1;loop++)
     {
       length = length * 256 + * pData ;
       pData ++; // past this one 
    }
  }
  else 
  {
    pData ++; // point past the length field
  }
  * iLength= length;  // return this value
  return pData; // the next valid data
}

int printASN(char *  inData, int lData, int inIndent)
{
  #define SEQUENCE 0x30
  #define INTEGER  0x02
  #define OCTET    0x04
  #define SET      0x31
  #define OID      0x06
  #define CONTEXT  0xA0  
  #define FILLER   0x05
  #define UNKNOWN13 0x13 
  
#define define V_ASN1_EOC 0     
#define V_ASN1_BOOLEAN 1
#define V_ASN1_INTEGER 2
#define V_ASN1_BIT_STRING 3
#define V_ASN1_OCTET_STRING 4
#define V_ASN1_NULL 5
#define V_ASN1_OBJECT 6
#define V_ASN1_OBJECT_DESCRIPTOR 7
#define V_ASN1_EXTERNAL 8
#define V_ASN1_REAL 9
#define V_ASN1_ENUMERATED 10
#define V_ASN1_UTF8STRING 12
#define V_ASN1_SEQUENCE 16
#define V_ASN1_SET 17
#define V_ASN1_NUMERICSTRING 18
#define V_ASN1_PRINTABLESTRING 19
#define V_ASN1_T61STRING 20
#define V_ASN1_TELETEXSTRING 20
#define V_ASN1_VIDEOTEXSTRING 21
#define V_ASN1_IA5STRING 22
#define V_ASN1_UTCTIME 23
#define V_ASN1_GENERALIZEDTIME 24
#define V_ASN1_GRAPHICSTRING 25
#define V_ASN1_ISO64STRING 26
#define V_ASN1_VISIBLESTRING 26
#define V_ASN1_GENERALSTRING 27
#define V_ASN1_UNIVERSALSTRING 28
#define V_ASN1_BMPSTRING 30

 
  int indent = inIndent + 1;
  if (indent > 20) 
  {
    printf("Too many levels of nesting\n");
    return -1;
  }
  char function ;
  long length;
  int loop;
  int l1;
  int  dataLength;
  char * pData = inData;
  // printf("\n\nPRINTASN\n");
  // printf("top\n");
  // printHex(stdout,pData,32);

  function = * pData;
  pData ++;
  unsigned char c;
  c = * pData;
  char * indentString = "================================================";
  char * pIndent = indentString+ (strlen(indentString)- 2 * indent);

  length = c;
  #ifdef delete
  //    *pData; // DER length field
  // printf("Into printasn length %2.2x . %d\n",c,length);
  // printf("function %2.2x\n",function);
 
  if (length > 128  ) // then complex length field
  {
 //     printf("+==complex length\n");
     l1 = *pData & 0x7f ;//b remove the top bit
     length = 0;
     pData ++; // move over der length

     for (loop = 0; loop < l1;loop++)
     {
       length = length * 256 + * pData ;
       pData ++; // past this one 
    }
    int rc;
    if (pData + length > inData + lData)
    {
      printf("Invalid data, %ld exceeding passed length, %d\n",length,lData);
      printHex(stdout, inData,64);
      return  -1;    
    }
    
  }
  else 
  {
    pData ++; // point past the length field
  }
  #endif 

  if (function != SEQUENCE)
  {
    printf("Unexpected data\n");
    printHex(stdout,inData,32);
    return -1;    
  }

  char * p1;
  int  l1;
  p1 = getLength(pData,&l1);
  printHex(stdout,p1,32);
  return length;
  


  dataLength = length;  // return this value
  // printf("Length data %ld content %2.2x\n",length,* pData);
  switch( function)
  {
      case SEQUENCE:
         printf("%s %d SEQUENCE \n",pIndent,indent);
         while (length > 0)
         {
            int rLength;
            rLength = printASN(pData, length, indent);
            printf("Return length was %d\n",rLength);
            if (rLength < 0) return  rLength;
            pData += rLength ; // move it on
            length = length - rLength; // subtract it 
          } 
          printf("End of sequence\n");
      case SET:
         printf("%s %d SET \n",pIndent,indent);
         while (length > 0)
         {
            int rLength;
            rLength = printASN(pData, length, indent);
            printf("Return length was %d\n",rLength);
            if (rLength < 0) return  rLength;
            pData += rLength ; // move it on
            length = length - rLength; // subtract it 
          }   
          printf("%s End of SET\n",pIndent);
         break;
      case OID:
         printf("%s %d OID \n",pIndent,indent);
         // printHex(stdout,pData,length);
         char buffer[50];
         char * pReturned;
         pReturned = extractOID(pData,length,&buffer[0]);
         printf("%s OID:%s\n",pIndent,pReturned);
         pData += length;
         // return pData; // next field
         break; 
      case INTEGER:
         printf("%s %d INTEGER \n",pIndent,indent);
         printHex(stdout,pData,length);
         pData += length;
         // return pData; // next field
         break; 
      case  V_ASN1_UTCTIME:
         printf("%s %d UTCTIME \n",pIndent,indent);
         printHex(stdout,pData,length);
         pData += length;
         // return pData; // next field
         break;  
      case  OCTET:
         printf("%s %d OCTET \n",pIndent,indent);
         printHex(stdout,pData,length);
         pData += length;
         // return pData; // next field
         break;      
        
      case CONTEXT: // a specual character
      {
         printf("%s %d CONTEXT \n",pIndent,indent);
         int rLength;
         //rLength = printASN(pData, length, indent);
         //printf("Return length was %d\n",rLength);
         //printHex(stdout,pData,length);
         rLength = printASN(pData, length, indent);
         printf("Return length was %d\n",rLength);
         if (rLength < 0) return  rLength;
         pData += rLength ; // move it on
         length = length - rLength; // subtract it 
         //printHex(stdout,pData,128);
         //pData += length;
      }   
         // return pData; // next field
         break;     
      case FILLER:
         printf("%s %d FILLER \n",pIndent,indent);
         printHex(stdout,pData,length);
         pData += length;
         // return pData; // next field
         break;    
       case UNKNOWN13:
         printf("%s %d UNKNOWN13 \n",pIndent,indent);
         printHex(stdout,pData,length);
         pData += length;
         // return pData; // next field
         break;            
     default:
         printf("%s %d PRINTASN....Unknown data type %2.2x\n",
           pIndent,indent,function); 
         printHex(stdout,pData,length); 
         pData += length; 
  }
  return pData - inData; 
}

#endif