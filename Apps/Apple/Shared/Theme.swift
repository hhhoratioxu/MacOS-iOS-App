import SwiftUI

enum AetherTheme {
    static let ink = Color(red: 0.07, green: 0.11, blue: 0.16)
    static let tide = Color(red: 0.18, green: 0.55, blue: 0.58)
    static let mist = Color(red: 0.93, green: 0.95, blue: 0.96)
    static let ember = Color(red: 0.78, green: 0.42, blue: 0.28)

    static let cardRadius: CGFloat = 18
}

struct AetherCard<Content: View>: View {
    @ViewBuilder var content: Content

    var body: some View {
        content
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: AetherTheme.cardRadius, style: .continuous))
    }
}
