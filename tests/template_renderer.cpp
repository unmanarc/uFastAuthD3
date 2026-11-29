#include <Mantids30/Core/Memory/streamable_file.h>
#include <Mantids30/Core/Memory/streamable_string.h>
#include <Mantids30/Scripting/MantidsLang/mantidslang.h>

#include <boost/json.hpp>
#include <fcntl.h>
#include <iostream>
#include <iterator>
#include <memory>
#include <string>

/**
 * @brief Render one portal page with the installed MantidsLang implementation.
 * @param argc Number of arguments; expects a document root and a template path.
 * @param argv Program arguments. The JSON request context is read from standard input.
 * @return Zero on success; nonzero if the source cannot be opened or rendered.
 */
int main(int argc, char **argv)
{
    if (argc != 3)
    {
        std::cerr << "Usage: template_renderer DOCUMENT_ROOT TEMPLATE < context.json\n";
        return 2;
    }

    auto source = std::make_shared<Mantids30::Core::Memory::Streams::StreamableFile>();
    if (source->open(argv[2], O_RDONLY, 0) == -1)
    {
        std::cerr << "Unable to open template\n";
        return 1;
    }

    const std::string json{std::istreambuf_iterator<char>(std::cin), std::istreambuf_iterator<char>()};
    auto context = std::make_shared<boost::json::value>(boost::json::parse(json));
    Mantids30::Scripting::MantidsLang renderer(source, context);
    // Match the web engine: only the outer parser receives the document root.
    renderer.setDefaultPath(argv[1]);
    Mantids30::Core::Memory::Streams::StreamableString output;
    if (!renderer.streamTo(&output))
    {
        std::cerr << "Template rendering failed\n";
        return 1;
    }
    std::cout << output.getValue();
    return 0;
}
