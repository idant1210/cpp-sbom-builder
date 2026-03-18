cmake_minimum_required(VERSION 3.10)
project(SBOMTest)

# Find packages
find_package(OpenSSL REQUIRED)
find_package(Boost REQUIRED)
find_package(fmt REQUIRED)

# Create executable
add_executable(app src/main.cpp)

# Include directories (if needed explicitly)
target_include_directories(app PRIVATE 
    ${Boost_INCLUDE_DIRS}
)

# Link libraries
target_link_libraries(app PRIVATE 
    OpenSSL::SSL
    OpenSSL::Crypto
    fmt::fmt
)