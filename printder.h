
char *  print_der_sequence(char * p, int depth)
{
  int l = * p; // get the length
  printf("der_sequence length %i\n",l);
  if (l > 0x80) 
    {
      printf("der length too long\n");
      return p+l;
    }
    return p + l;
}

void print_der(char * p,int depth)
{

  if (* p == 0x30) 
    print_der_sequence(p+1,depth+1);
}

char * print_der_nested(char *p, int depth)
{
  char * pp = p;
  int type = * pp; 
  int l = *(pp +1);
  char output[80];
  char * which;
  //printf("der_nested length %i\n",l);b
  //int c;
  // c = * pp;
  // printf("print _der_nested depth %i %2.2x\n", depth, c);
  if (l > 0x80) 
    {
      printf("der length too long\n");
      return pp;
    }
  char * pend = pp + l;  
  switch (type)
  {
    case 0x30:
     for (pp = pp ;pp < pend;)
      {
          pp = print_der_nested(pp+2,depth+1); // call routine and update ptr 
      }
      break;

    case 0x02:    // integer
    case 0x03:    // bitstring
    case 0x04:    // octet
    case 0x87:    // dotted address
    case 0x80:    // context

    switch(type)
      {
        case 0x02: which = "Integer"; break;    // integer
        case 0x03: which = "BitString"; break;   // bitstring
        case 0x04: which = "Octet"; break;    // octet
        case 0x87: which = "Dotted address"; break;   // dotted address
        case 0x80: which = "Context"; break;  // context 
      }
      printf("DER %s: 0x%s\n",which, hexof(pp+2,l,&output[0]));
      pp = pp+ l + 1;
      break;
    case 0x16: // ia5 string 
       printf("DER IA5String: %*.*s\n",l,l,A2E(pp+2,l));
        pp = pp+ l + 1;
        break; 
    
    default:
        {
          printf("Unhandled der %x \n",type);
          printHex(stdout,pp,16);
          pp = pp+ l + 1;
        }      
  }
  return pp + l; // past this one
}
