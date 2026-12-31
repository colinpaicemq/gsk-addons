#include <iostream>
#include "stddef.h"
#include <sys/time.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <cmqc.h>
#include <cmqstrc.h>
#include <stdlib.h>
#include <stdio.h>
#include <string>

#include <gsi.h>
std::string hello()
{
  std::string word = "hello world";
  return word;
}

using std::string;
int main()
{
	// char * p;
  char * pName = "ABC";
  gsi g = gsi(pName);
  string w = "POST";
  w = w+w; 
  std::string word2 = hello(); 
  std::cout << word2 << std::endl;
  std::cout << hello() << std::endl;
  std::cout << w <<  std::endl;
//	std::cin.get();

	return 0;
}


