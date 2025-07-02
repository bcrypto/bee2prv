/*
*******************************************************************************
\file info.h
\project bee2prv [Provider for bee2 usage in OpenSSL]
\brief Common info
\created 2025.07.02
\version 2025.07.02
\copyright The bee2prv authors
\license Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
*******************************************************************************
*/

/*!
*******************************************************************************
\file info.h
\brief Общая информация
*******************************************************************************
*/


#ifndef __BEE2PRV_INFO
#define __BEE2PRV_INFO

#define BEE2PRV_NAME			"Bee2prv"
#define BEE2PRV_VERSION_MAJOR	"0"
#define BEE2PRV_VERSION_MINOR 	"1"
#define BEE2PRV_VERSION_PATCH	"1"

#define BEE2PRV_VERSION\
		BEE2PRV_VERSION_MAJOR "." BEE2PRV_VERSION_MINOR "." BEE2PRV_VERSION_PATCH

#define BEE2PRV_VERSION_NUM\
		0, 1, 1

/*!
*******************************************************************************
\mainpage Криптографический провайдер Bee2prv для OpenSSL

\version 0.1.1

\section toc Содержание

-#	\ref descr
-#	\ref make
-#	\ref license

\section descr Описание

Библиотека bee2prv является провайдером для популярной криптографической 
библиотеки OpenSSL. Провайдер предоставляет криптографические сервисы библиотеки 
bee2 в инфрастуктуре OpenSSL.

\section make Сборка

Подготовка конфигурационных файлов:

\verbatim
mkdir build
cd build
cmake  ..
\endverbatim

Конфигурация отладочной версии:

\verbatim
cmake -DCMAKE_BUILD_TYPE=Debug ..
\endverbatim

Конфигурация со средствами мониторинга покрытия:

\verbatim
cmake -DCMAKE_BUILD_TYPE=Coverage ..
\endverbatim

Конфигурация со средствами проверки адресов (AddressSanitizer):

\verbatim
cmake -DCMAKE_BUILD_TYPE=ASan ..
cmake -DCMAKE_BUILD_TYPE=ASanDbg ..
\endverbatim

Конфигурация со средствами проверки памяти (MemorySanitizer):

\verbatim
cmake -DCMAKE_BUILD_TYPE=MemSan ..
cmake -DCMAKE_BUILD_TYPE=MemSanDbg ..
\endverbatim

Конфигурация со строгой компиляцией:

\verbatim
cmake -DCMAKE_BUILD_TYPE=Check ..
\endverbatim

Сборка:

\verbatim
make
\endverbatim

Установка:

\verbatim
make install
\endverbatim

\section license Лицензия

Библиотека распространяется на условиях Apache License, Version 2.0. 

*******************************************************************************
*/

#endif // __BEE2PRV_INFO
