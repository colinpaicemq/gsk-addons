#ifndef COLINSTART 
#define COLINSTART 


#define SEQUENCE 0x30
#define INTEGER  0x02
#define OCTET    0x04
#define SET      0x31
#define OID      0x06
#define CONTEXT  0xA0  
#define FILLER   0x05
#define UNKNOWN13 0x13 
//  0x16 is an ASCII string
#define IIA5String  0x16
#define OPTIONAL 0x80
//  type 2  dNSNamefield
#define DNS 0x82
// IP address
#define IPADDRESS 0x87
#define OCTET    0x04
#define BITSTRING  0x03

#include <string>
#include <iostream>
#include <exception>  
#include <stdio.h>

class colinException : public std::exception
{
  std::string m_msg;
public:

  colinException(const char * fileName, int line, char * expected)
   //: m_msg(std::string("Colins exception") + std::string(fileName) + 
   //  std::string(expected) )
  {
      char str[7];
      sprintf (&str[0],"%d", line);
      m_msg  = std::string("Colins exception") + std::string(fileName) 
       + std::string(str) + std::string(expected);
  }

  virtual const char* what() const throw()
  {
    return m_msg.c_str();
  }
};

#define checkType(name) \
if (*pData != name)  \
   {   \
    printf("MAC 226 File %s line %d: Expected %s\n",__FILE__,__LINE__,#name);\
    printHex(stdout,pData,16); \
    return (char * ) 0 ;\
  }
#define checkAndGetNext(type,a,b) \
 a = getLength2(type,__FILE__,__LINE__,a,b, #type);\
 if ( a == 0) return (char * ) 0;  // there was a problem

 #define checkAndGetNextThrow(type,a,b) \
 a = getLength2(type,__FILE__,__LINE__,a,b, #type);\
 if ( a == 0) throw (colinException(__FILE__,__LINE__,#type));

 #define checkAndGetNextRC4(type,a,b) \
 a = getLength2(type,__FILE__,__LINE__,a,b, #type);\
 if ( a == 0) return 4;  // there was a problem
 
// #define checkAndGetNextC(type,a,b) 
// a = getLength2(type,__FILE__,__LINE__,a,b, #type);\
// if ( a == 0) return (char *) 0 ;  // there was a problem
 

//#define checkTypeP(name) \
//if (*pData != name)  \
//   {   \
//      printf("MAC 242 File %s line %d: Expected %s\n",__FILE__,__LINE__,#name);\
//      printHex(stdout,pData,16); \
//      return (char *) 0 ;\
//  }  

#include <OIDS.h>

char * getLength(char * pInData, int * iLength)
{
  // move past the function
  char * pData = pInData;
  pData ++;
  unsigned char c;
  c = * pData;
  int length = c;

  if (length > 128  ) // then complex length field
  {
     int l1 = *pData & 0x7f ;// remove the top bit
     length = 0;
     pData ++; // move over der length

     for (int loop = 0; loop < l1;loop++)
     {
       length = length * 256 + * pData ;
       pData ++; // past this one 
    }
  }
  else 
  {
    pData ++; // point past the length field
  }
  // printf("?? %s %d  length %d\n",__FILE__,__LINE__,length);
  * iLength= length;  // return this value
  return pData; // the next valid data
 }



char * getLength2(char type,char * fileName, int line, char * pInData, int * iLength, char * sType)
{
  
   if (*pInData != type)  
   {   
    printf(" File %s line %d: Expected %s %2.2x \n",fileName,line,sType,type);
    printHex(stdout,pInData,16); 
    return (char *)  0;
  } 
  return getLength(pInData, iLength); // the data past the length
}



#endif 