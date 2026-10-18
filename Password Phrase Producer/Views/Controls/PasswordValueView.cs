using Microsoft.Maui.Controls.Shapes;
using Password_Phrase_Producer.Services;

namespace Password_Phrase_Producer.Views.Controls;

/// <summary>A masked secret with explicit reveal and the app's expiring clipboard.</summary>
public sealed class PasswordValueView : ContentView
{
    public static readonly BindableProperty ValueProperty = BindableProperty.Create(nameof(Value), typeof(string),
        typeof(PasswordValueView), string.Empty, propertyChanged: (view, _, _) => ((PasswordValueView)view).Reset());
    private readonly Label _label;
    private readonly ImageButton _reveal;
    private bool _visible;

    public string Value { get => (string)GetValue(ValueProperty); set => SetValue(ValueProperty, value ?? string.Empty); }

    public PasswordValueView()
    {
        _label = new Label { FontSize = 14, LineBreakMode = LineBreakMode.CharacterWrap, VerticalOptions = LayoutOptions.Center };
        _label.SetDynamicResource(Label.TextColorProperty, "TextSecondary");
        _reveal = CreateButton("eyeoff.png", "Passwort anzeigen");
        _reveal.Clicked += (_, _) => { _visible = !_visible; Refresh(); };
        var copy = CreateButton("copy.png", "Passwort kopieren");
        copy.Clicked += async (_, _) =>
        {
            if (string.IsNullOrEmpty(Value)) return;
            await SensitiveClipboard.CopyAsync(Value);
            await ToastService.ShowCopiedAsync("Passwort");
        };
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitionCollection(new ColumnDefinition(GridLength.Star), new ColumnDefinition(GridLength.Auto), new ColumnDefinition(GridLength.Auto)), ColumnSpacing = 8 };
        var field = new Border { StrokeThickness = 0, Padding = new Thickness(12, 10), StrokeShape = new RoundRectangle { CornerRadius = 4 }, Content = _label };
        field.SetDynamicResource(BackgroundColorProperty, "BackgroundInput");
        grid.Add(field);
        grid.Add(_reveal, 1);
        grid.Add(copy, 2);
        Content = grid;
        Reset();
    }

    private static ImageButton CreateButton(string source, string description)
    {
        var button = new ImageButton { Source = source, WidthRequest = 40, HeightRequest = 44, Padding = 12, CornerRadius = 4, VerticalOptions = LayoutOptions.Start };
        button.SetDynamicResource(BackgroundColorProperty, "BackgroundInput");
        SemanticProperties.SetDescription(button, description);
        return button;
    }

    public void Clear()
    {
        RemoveBinding(ValueProperty);
        Value = string.Empty;
        Reset();
    }

    private void Reset() { _visible = false; Refresh(); }
    protected override void OnBindingContextChanged() { base.OnBindingContextChanged(); Reset(); }
    private void Refresh()
    {
        _label.Text = _visible ? Value : new string('•', Math.Min(Value?.Length ?? 0, 20));
        _reveal.Source = _visible ? "eye.png" : "eyeoff.png";
    }
}
